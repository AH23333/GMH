"""ModelPort：模型端口协议 + 双适配器（L5 切片 A；蓝图 §8.2 时序 MP 段）。

- ModelPort 产出**生成型 EventDraft**（intermediary_judgment，output_kind
  ="text"）：四元 hash 必有（input_hash / model / prompt_version /
  output_hash），hlc/seq/prev_hash 由 EWS 补齐——蓝图 §9 的 GeneratedEvent
  是落盘后形态，端口产出是落盘前 draft（唯一事件入口看护）；
- output_hash = 模型输出 content 的内容对象 hash（与 tool_result 同构）；
  响应信封全体字节另记 payload.model_response_hash 取证（v5.4
  "output_hash 覆盖输出全体字节"在引用列表架构下落为双 hash）；
- ApiModelAdapter 经 EgressProxyClient（security 薄边界）：凭据零接触
  （注入全在代理进程），OpenAI chat/completions 协议形态；
- fail-closed（不产半截 draft）：信封 status != 200 / 响应形态非法 /
  空回复 → ValueError；代理不可达 / 上游连接失败 → EgressUpstreamError
  透传；两者都不吞不重试（熔断/重试归 AgentLoop）；
- HumanModelAdapter：人工纠偏形（model="human" + prompt_version="manual"，
  架构钉死）——同一端口可替换；
- prompt 版本纪律（G3/G4 同尺可比）：SYSTEM_PROMPT 改动必须换
  PROMPT_VERSION 串。
"""

from typing import Protocol, runtime_checkable

import uuid_utils

from harness.protocol.canonical import JSONValue, jcs_sha256_hex
from harness.protocol.event import EventDraft
from harness.security.egress_client import EgressProxyClient
from harness.session import SessionContext
from harness.substrate.view_store import ViewStore
from harness.versioning.event_write_service import EventWriteService

#: prompt 版本（SYSTEM_PROMPT 改动必须换版本串，G3/G4 同尺可比）
PROMPT_VERSION = "model-port-v0-2026-11-26"

SYSTEM_PROMPT = (
    "你是事件流治理系统的中间裁决模型。你将看到一段已发生事件的流水视图"
    "（每行一条事件摘要）。请基于这些事件给出下一步的中间裁决意见："
    "直接输出裁决文本，不要输出寒暄或元话语。"
)


@runtime_checkable
class ModelPort(Protocol):
    """模型端口协议：视图 → 生成型 EventDraft（蓝图 §9）。"""

    def invoke(self, input_hash: str, session: SessionContext) -> EventDraft: ...


def _extract_content(body: JSONValue) -> str:
    """OpenAI chat/completions 响应体 → content 文本（fail-closed 解析）。"""
    if not isinstance(body, dict):
        msg = f"响应体不是 JSON 对象: {type(body).__name__}"
        raise ValueError(msg)
    choices = body.get("choices")
    if not isinstance(choices, list) or not choices:
        msg = "响应体缺少非空 choices（fail-closed）"
        raise ValueError(msg)
    first = choices[0]
    if not isinstance(first, dict):
        msg = "choices[0] 不是 JSON 对象（fail-closed）"
        raise ValueError(msg)
    message = first.get("message")
    if not isinstance(message, dict):
        msg = "choices[0] 缺少 message 对象（fail-closed）"
        raise ValueError(msg)
    content = message.get("content")
    if not isinstance(content, str) or content == "":
        msg = (
            "message.content 缺失或为空（fail-closed：不产半截 draft）"
            f"；finish_reason: {first.get('finish_reason')!r}"
            f"；响应体摘要: {str(body)[:300]}"
        )
        raise ValueError(msg)
    return content


class ApiModelAdapter:
    """真实模型适配器：经 EgressProxyClient 调上游 API（凭据零接触）。

    写路径必经 EWS.persist_content（LF-01：模型输出写前过 Redactor）；
    渲染读经 EWS.read_content——上层不直连 ContentStore。
    """

    def __init__(
        self,
        client: EgressProxyClient,
        view_store: ViewStore,
        ews: EventWriteService,
        api_base_url: str,
        model_name: str,
        max_tokens: int = 2048,
    ) -> None:
        self._client = client
        self._view_store = view_store
        self._ews = ews
        self._api_base_url = api_base_url.rstrip("/")
        self._model_name = model_name
        self._max_tokens = max_tokens

    def invoke(self, input_hash: str, session: SessionContext) -> EventDraft:
        """视图解引用 → messages → 上游调用 → 输出入对象 → 生成型 draft。"""
        vo = self._view_store.get(input_hash)
        lines = [
            self._ews.read_content(ref).decode("utf-8") for ref in vo.refs
        ]
        user_text = "\n".join(lines)
        payload: dict[str, JSONValue] = {
            "model": self._model_name,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_text},
            ],
            "max_tokens": self._max_tokens,
        }
        response = self._client.request(
            self._api_base_url + "/chat/completions", payload
        )
        if response.status != 200:
            msg = f"上游 API 返回 HTTP {response.status}（fail-closed）"
            raise ValueError(msg)
        content = _extract_content(response.body)
        envelope_hash = jcs_sha256_hex(response.body)
        ref = self._ews.persist_content(content.encode("utf-8"), "text", session)
        return EventDraft(
            event_type="intermediary_judgment",
            writer_id=session.writer_id,
            uuid_v7=str(uuid_utils.uuid7()),
            intent="respond",
            decision="allow",
            output_kind="text",
            payload={"model_response_hash": envelope_hash},
            input_hash=input_hash,
            model=self._model_name,
            prompt_version=PROMPT_VERSION,
            output_hash=ref.hash,
        )


class HumanModelAdapter:
    """人工纠偏适配器：预置文本走同一端口形态（架构钉死 manual 形）。"""

    def __init__(self, ews: EventWriteService, text: str) -> None:
        self._ews = ews
        self._text = text

    def invoke(self, input_hash: str, session: SessionContext) -> EventDraft:
        ref = self._ews.persist_content(self._text.encode("utf-8"), "text", session)
        return EventDraft(
            event_type="intermediary_judgment",
            writer_id=session.writer_id,
            uuid_v7=str(uuid_utils.uuid7()),
            intent="manual-correction",
            decision="allow",
            output_kind="text",
            input_hash=input_hash,
            model="human",
            prompt_version="manual",
            output_hash=ref.hash,
        )
