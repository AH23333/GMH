"""ToolDispatcher：工具派发（L5 切片 A；蓝图 §8.2 时序 TD 段）。

- dispatch(已落盘 tool_call 事件, session) → tool_result 的 EventDraft
  （**不落盘**：落盘统一归 AgentLoop——唯一事件入口 chokepoint 与 deny
  熔断计数都在那里；蓝图 §8.2 时序 TD→EWS 边运行时由 AL 承接）；
- 工具函数签名 Tool(args, session) -> str：结果文本进对象存储，
  output_hash = 结果对象 hash（与模型输出同构——引用列表架构）；
- 错误喂回（模型自纠，v5.4）：工具异常 / 未知工具 → is_error 结果对象，
  不熔断不重试（熔断归 AgentLoop）；错误文本含异常信息（可读喂回）；
- 载荷约定（本切片钉死）：tool_call.payload = {tool_name, arguments}；
  tool_result.payload = {tool_name, is_error}；
- 写路径必经 EWS.persist_content（LF-01：工具结果写前过 Redactor——
  最可能带 token/env dump 的位置）；
- fail-closed：tool_call 载荷缺 tool_name → ValueError（协议层错误不是
  工具执行错误，不喂回）。
"""

from collections.abc import Callable

import uuid_utils

from harness.protocol.canonical import JSONValue
from harness.protocol.event import Event, EventDraft
from harness.session import SessionContext
from harness.versioning.event_write_service import EventWriteService

type Tool = Callable[[dict[str, JSONValue], SessionContext], str]


class ToolDispatcher:
    """工具派发器（主进程单例；工具注册表构造注入）。"""

    def __init__(
        self,
        ews: EventWriteService,
        tools: dict[str, Tool],
    ) -> None:
        self._ews = ews
        self._tools = dict(tools)

    def dispatch(self, call: Event, session: SessionContext) -> EventDraft:
        """已落盘 tool_call → tool_result draft（不落盘）。"""
        payload = call.payload if isinstance(call.payload, dict) else None
        if payload is None or "tool_name" not in payload:
            msg = f"tool_call 载荷缺 tool_name（载荷约定 fail-closed）: {payload!r}"
            raise ValueError(msg)
        tool_name = payload["tool_name"]
        arguments = payload.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}
        is_error = False
        tool = self._tools.get(tool_name) if isinstance(tool_name, str) else None
        if tool is None:
            result_text = f"error: unknown tool {tool_name!r}"
            is_error = True
        else:
            try:
                result_text = tool(arguments, session)
            except Exception as error:  # 任何工具异常都喂回模型（v5.4 错误喂回）
                result_text = f"error: {error}"
                is_error = True
        ref = self._ews.persist_content(result_text.encode("utf-8"), "text", session)
        return EventDraft(
            event_type="tool_result",
            writer_id=session.writer_id,
            uuid_v7=str(uuid_utils.uuid7()),
            intent="tool:" + str(tool_name),
            decision="allow",
            output_kind="tool_result",
            call_id=call.uuid_v7,
            payload={"tool_name": str(tool_name), "is_error": is_error},
            output_hash=ref.hash,
        )
