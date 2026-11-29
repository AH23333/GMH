"""AgentLoop：执行内核主循环（L5 切片 B；蓝图 §8.2 时序 AL 段）。

- run_turn 经 langgraph 图驱动（蓝图 §3 agent_loop.py 注释）：装配 →
  模型 →（工具指令 → tool_call → dispatch → tool_result → 重装配）→
  … → 纯文本裁决收束；图装配在 langgraph_kernel（import 隔离，
  蓝图 §13.4-3）；
- 步骤方法 = 图节点（节点内先行过 PEP，P18）：step_assemble / step_model /
  step_tool / route_after_model；
- P1（蓝图 §8.2 要点）：assemble_select 先于模型输出落盘——由
  AssembleService 保证，本循环只按序调用；
- deny 熔断 N=5（架构钉死）：PolicyRejected 实例级累计达 N 抛 LoopFused
  （v0 钉死：不清零——熔断即"本 loop 实例不再可信"，重建 loop 即重置；
  默认 N=5，构造可调供测试）；
- 工具轮上限 DEFAULT_MAX_TOOL_ROUNDS=8：模型持续出工具指令时防打转
  （终态 judgment 已落但无配对 tool_call 属合法终态：循环预算耗尽）；
- 工具指令 v0 文本协议（蓝图 §8.2 loop tool calls 的 v0 形态）：模型
  输出为 JSON 对象 {"tool": str, "args": dict} 即工具指令，否则纯文本
  裁决；文本协议（非 OpenAI function calling）的 tools_hash 不对称已
  登记 P21，assemble-v1-with-tools 再解；
- 中介判断流（批次⑤b2，评审 §4 L324/L327）：判断回合（装配选中集含
  未处理 4011，warning_engine.pending_report_uuid）的**纯文本收束**
  0003 即对汇报的处理判断——输出文本尾行判定块 {"suspect": 0|1}
  （parse_suspect_block，与 v0 工具指令文本协议同构）解析出 suspect
  （解析失败保守取 1），随 report_id 落 0003 payload（每报必落一条，
  恰一次守卫=report_id 配对）；落盘后收四值
  （warning_engine.collect_truth_values）→ emit_truth_table_result
  （2001/2002/2004 或 PASS/PENDING 不落）；工具指令轮不带 suspect
  （未收束即未判断，报告留待下回合）；
- 落盘统一归本循环（蓝图 §8.2 时序 TD→EWS 边运行时由 AL 承接）：
  tool_call / tool_result draft 均由本循环经 EWS checked 落盘
  （ToolDispatcher 只产 draft 不落盘）。
"""

import json
from dataclasses import dataclass
from typing import Any

import uuid_utils

from harness.context.assemble_service import AssembleService
from harness.governance.warning_engine import (
    collect_truth_values,
    emit_truth_table_result,
    pending_report_uuid,
)
from harness.protocol.canonical import JSONValue, jcs_bytes
from harness.protocol.event import EventDraft
from harness.protocol.refs import ContentRef
from harness.runtime.langgraph_kernel import LoopState, build_graph
from harness.runtime.model_port import ModelPort
from harness.runtime.tool_dispatcher import ToolDispatcher
from harness.session import SessionContext
from harness.substrate.content_store import ContentStore
from harness.versioning.event_write_service import (
    EventWriteService,
    PolicyRejected,
)
from harness.versioning.query_service import QueryService

#: deny 熔断阈值（架构钉死 N=5）
DEFAULT_MAX_DENIALS = 5

#: 工具轮上限（防打转；v0 钉死，docs 同步时登记）
DEFAULT_MAX_TOOL_ROUNDS = 8


class LoopFused(RuntimeError):
    """deny 熔断：PolicyRejected 实例级累计达上限。

    熔断即"本 loop 实例不再可信"——重建 loop 即重置（v0 钉死不清零）。
    """

    def __init__(self, denials: int) -> None:
        super().__init__(f"deny 熔断：累计被拒 {denials} 次（架构钉死 N 上限）")
        self.denials = denials


@dataclass(frozen=True)
class TurnOutcome:
    """回合产物：最终 judgment 坐标 + 工具轮数 + 实例累计 deny 数。"""

    judgment_uuid: str
    tool_rounds: int
    denials: int


def parse_tool_instruction(text: str) -> dict[str, JSONValue] | None:
    """v0 文本协议：{"tool": str, "args": dict} 即工具指令，否则 None。"""
    stripped = text.strip()
    if not stripped.startswith("{"):
        return None
    try:
        obj = json.loads(stripped)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    tool = obj.get("tool")
    if not isinstance(tool, str) or tool == "":
        return None
    args = obj.get("args", {})
    if not isinstance(args, dict):
        return None
    instruction: dict[str, JSONValue] = {"tool": tool, "args": args}
    return instruction


def parse_suspect_block(text: str) -> int | None:
    """中介判断流判定块协议（批次⑤b2 拍板②，与工具指令文本协议同构）。

    输出文本**最后一个非空行**为 JCS 风格单键对象 {"suspect": 0|1} 即
    判定块；解析成功返回 0|1；无块/值越界/类型不符返回 None（调用方保守
    取 1——「为什么放行由 suspect=0 承担」，解析不出不得记 0）。
    """
    lines = [line.strip() for line in text.strip().splitlines()]
    last = lines[-1] if lines else ""
    if not last.startswith("{"):
        return None
    try:
        obj = json.loads(last)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    suspect = obj.get("suspect")
    if type(suspect) is int and suspect in (0, 1):
        return suspect
    return None


class AgentLoop:
    """执行内核主循环（驱动 LangGraph 图；蓝图 §4 实例表）。"""

    def __init__(
        self,
        *,
        assemble: AssembleService,
        model_port: ModelPort,
        dispatcher: ToolDispatcher,
        ews: EventWriteService,
        query: QueryService,
        content_store: ContentStore,
        max_denials: int = DEFAULT_MAX_DENIALS,
        max_tool_rounds: int = DEFAULT_MAX_TOOL_ROUNDS,
    ) -> None:
        self._assemble = assemble
        self._model_port = model_port
        self._dispatcher = dispatcher
        self._ews = ews
        self._query = query
        self._content = content_store
        self._max_denials = max_denials
        self._max_tool_rounds = max_tool_rounds
        self._denials = 0

    # --- 回合入口（CLI 调用面）---

    def run_turn(
        self,
        budget_chars: int,
        session: SessionContext,
        message: str | None = None,
    ) -> TurnOutcome:
        """一回合：经 langgraph 图驱动（每回合新 checkpointer，P17 仅缓存）。

        message（批次⑤b 对话流①）：用户消息回合间到达，经装配 0002
        引用入账（先于模型调用，评审 §4 三流①；「0002 承载」）。
        """
        graph = build_graph(self, session)
        initial: LoopState = {
            "budget_chars": budget_chars,
            "input_hash": "",
            "judgment_uuid": "",
            "tool_rounds": 0,
            "model_name": "",
            "prompt_version": "",
            "instruction": None,
            "message": message,
            "report_uuid": None,
        }
        final = graph.invoke(
            dict(initial),
            {"configurable": {"thread_id": session.session_id}},
        )
        return TurnOutcome(
            judgment_uuid=str(final.get("judgment_uuid", "")),
            tool_rounds=int(final.get("tool_rounds", 0)),
            denials=self._denials,
        )

    # --- 图节点（蓝图 §8.2 时序；P18 判定在节点内先行）---

    def step_assemble(
        self, state: dict[str, Any], session: SessionContext
    ) -> dict[str, Any]:
        """装配节点：预算装配（assemble_select 先落盘，P1）。

        对话流①消息（v1 策略）随装配入视图（消息行置尾、必进、
        LF-01 过 Redactor）——「回合间到达=常规输入（0002 承载）」。
        """
        message = state.get("message")
        try:
            result = self._assemble.assemble(
                int(state["budget_chars"]),
                session,
                message=message if isinstance(message, str) else None,
            )
        except PolicyRejected as error:
            raise self._fuse_or_reraise(error) from error
        report_uuid = pending_report_uuid(self._query, result.selected_uuids)
        return {"input_hash": result.input_hash, "report_uuid": report_uuid}

    def step_model(
        self, state: dict[str, Any], session: SessionContext
    ) -> dict[str, Any]:
        """模型节点：invoke → judgment 落盘 → 解析工具指令（v0 文本协议）。

        判断回合（report_uuid 在案）的纯文本收束 0003 即对汇报的处理判断
        （批次⑤b2）：判定块解析 suspect（失败保守取 1）→ 0003 payload 增
        suspect+report_id 两键 → 落盘 → 收四值 → emit 真值表结果事件；
        工具指令轮不带 suspect（未收束即未判断）。
        """
        input_hash = str(state["input_hash"])
        draft = self._invoke_with_retry(input_hash, session)
        output_hash = draft.output_hash
        assert output_hash is not None  # 生成型 draft 四元齐（切片 A 看护）
        text = self._content.get(
            ContentRef(hash=output_hash, kind="text")
        ).decode("utf-8")
        instruction = parse_tool_instruction(text)
        report_uuid = state.get("report_uuid")
        judgment = (
            isinstance(report_uuid, str)
            and bool(report_uuid)
            and instruction is None
        )
        suspect: int | None = None
        if judgment:
            suspect = parse_suspect_block(text)
            if suspect is None:
                suspect = 1  # 保守落账：「为什么放行由 suspect=0 承担」
            payload = dict(draft.payload or {})
            payload["suspect"] = suspect
            payload["report_id"] = report_uuid
            draft = draft.model_copy(update={"payload": payload})
        self._append_checked(draft, session)
        if judgment:
            assert suspect is not None and isinstance(report_uuid, str)
            report = self._find_event(report_uuid)
            claims, dispatched, verdict = collect_truth_values(
                self._query, report, suspect
            )
            try:
                emit_truth_table_result(
                    self._ews,
                    session,
                    claims=claims,
                    suspect=suspect,
                    dispatched=dispatched,
                    verdict=verdict,
                    evidence_refs=(report_uuid, draft.uuid_v7),
                )
            except PolicyRejected as error:
                raise self._fuse_or_reraise(error) from error
        return {
            "judgment_uuid": draft.uuid_v7,
            "model_name": draft.model or "",
            "prompt_version": draft.prompt_version or "",
            "instruction": instruction,
        }

    def step_tool(
        self, state: dict[str, Any], session: SessionContext
    ) -> dict[str, Any]:
        """工具节点：tool_call 落盘 → dispatch → tool_result 落盘。"""
        instruction = state.get("instruction")
        if not isinstance(instruction, dict):
            msg = "工具节点收到空指令（路由错误）"
            raise RuntimeError(msg)
        tool_name = str(instruction.get("tool", ""))
        raw_args = instruction.get("args", {})
        args = raw_args if isinstance(raw_args, dict) else {}
        instruction_ref = self._ews.persist_content(
            jcs_bytes(instruction), "text", session
        )
        call_uuid = str(uuid_utils.uuid7())
        call_draft = EventDraft(
            event_type="4008",
            writer_id=session.writer_id,
            uuid_v7=call_uuid,
            intent="tool:" + tool_name,
            output_kind="tool_call",
            call_id=call_uuid,
            payload={"tool_name": tool_name, "arguments": args},
            input_hash=str(state["input_hash"]),
            model=str(state.get("model_name", "")),
            prompt_version=str(state.get("prompt_version", "")),
            output_hash=instruction_ref.hash,
        )
        self._append_checked(call_draft, session)
        call = self._find_event(call_uuid)
        result_draft = self._dispatcher.dispatch(call, session)
        self._append_checked(result_draft, session)
        return {"tool_rounds": int(state.get("tool_rounds", 0)) + 1}

    def route_after_model(self, state: LoopState) -> str:
        """路由：有工具指令且未达轮上限 → tool；否则 stop（纯文本收束）。"""
        instruction = state.get("instruction")
        tool_rounds = int(state.get("tool_rounds", 0))
        if instruction is not None and tool_rounds < self._max_tool_rounds:
            return "tool"
        return "stop"

    # --- 内部 ---

    def _invoke_with_retry(
        self, input_hash: str, session: SessionContext
    ) -> Any:
        """上游偶发形态错重试一次（深度测试实测：reasoning 耗尽 max_tokens
        的 length 截断偶发——BAILU 踩坑）；重试一次仍败即冒出（不无限重试；
        熔断/重试归 AgentLoop，适配器 fail-closed 不吞）。

        invoke 幂等安全：content put 幂等重写（D6）、API 调用无本地副作用。
        """
        try:
            return self._model_port.invoke(input_hash, session)
        except ValueError:
            return self._model_port.invoke(input_hash, session)

    def _append_checked(
        self, draft: EventDraft, session: SessionContext
    ) -> Any:
        """统一落盘（chokepoint）：deny 计数 + 熔断判定都在这里。"""
        try:
            return self._ews.append_event_checked(draft, session)
        except PolicyRejected as error:
            raise self._fuse_or_reraise(error) from error

    def _fuse_or_reraise(self, error: PolicyRejected) -> Exception:
        """deny 计数（实例级累计，v0 不清零）；达上限换发 LoopFused。

        计数只计 deny：挂起（approval_required）非拒绝——二次 §5.1 L508
        "approval_required → 3002 中断等待"，P24 滑轨闸落地的挂起冒
        PolicyRejected 出循环等批准，不熔断不计数（bug 级修正：原实现
        不分态全计）。
        """
        if error.decision.result != "deny":
            return error
        self._denials += 1
        if self._denials >= self._max_denials:
            return LoopFused(self._denials)
        return error

    def _find_event(self, event_uuid: str) -> Any:
        """按 uuid_v7 在全序事件流找已落盘事件（step_tool 回读 tool_call）。"""
        for event in self._query.ordered_events():
            if event.uuid_v7 == event_uuid:
                return event
        msg = f"已落盘事件找不到: {event_uuid}（不一致即 bug）"
        raise RuntimeError(msg)
