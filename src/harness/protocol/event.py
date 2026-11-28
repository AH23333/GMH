"""Event / GeneratedEvent / EventDraft / parse_event（L0，构想 3.2）。

校验规则：
- 生成型四元 hash 必有（input_hash / model / prompt_version / output_hash）；
- 确定型禁 input_hash / model / prompt_version（GeneratedEvent 专属字段 + extra=forbid）；
  output_hash 仅 tool_result 例外（结果内容走对象存储引用）；
- output_kind 封闭枚举：确定型必为 record（默认）；tool_call=tool_call；tool_result=tool_result；
  生成型不得为 record（record＝确定型默认：输出即事件记录本身）；
- call_id（v5.4）：tool_call＝自身 uuid_v7；tool_result / handoff 必有非空（指向配对 tool_call）；
  其余事件必须为空；
- payload（v5.4.3 审查补）：可空结构化载荷，按事件类型约定，注册表说明为准；
- to_json_dict 显式落 null：causal_parent_hlc / approval_ref（必有可空字段，保证 JCS 字节稳定）；
- 重放全序键四元组见 order.py；hlc 对象形 P2；approval_ref 对象形 P3。
"""

from typing import Self

from pydantic import BaseModel, ConfigDict, model_validator

from harness.protocol.canonical import JSONValue
from harness.protocol.hlc import HLC
from harness.protocol.refs import ApprovalRef
from harness.protocol.registry import (
    OUTPUT_KINDS,
    resolve_event_type,
)
from harness.protocol.schema import CURRENT_VERSION


class Event(BaseModel):
    """确定型/生成型事件基类（确定型实例不含生成型专属字段）。"""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: int = CURRENT_VERSION
    event_type: str
    hlc: HLC
    seq: int
    writer_id: str
    uuid_v7: str
    intent: str
    decision: str
    prev_hash: str
    causal_parent_hlc: HLC | None = None
    approval_ref: ApprovalRef | None = None
    output_kind: str = "record"
    call_id: str | None = None
    payload: dict[str, JSONValue] | None = None
    output_hash: str | None = None  # 确定型仅 tool_result 可用；生成型由子类收紧为必有
    reason_code: str | None = None
    decision_source: str | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        try:
            spec = resolve_event_type(self.event_type)
        except KeyError as exc:
            msg = f"未登记的 event_type: {self.event_type!r}（词表纪律：先登记后使用）"
            raise ValueError(msg) from exc
        if self.output_kind not in OUTPUT_KINDS:
            msg = f"未登记的 output_kind: {self.output_kind!r}（词表纪律：先登记后使用）"
            raise ValueError(msg)
        is_generated_instance = isinstance(self, GeneratedEvent)
        if spec.kind == "generated":
            if not is_generated_instance:
                msg = f"{self.event_type} 是生成型事件，必须以 GeneratedEvent 构造"
                raise ValueError(msg)
            if self.output_kind == "record":
                msg = "生成型事件 output_kind 不得为 record（record＝确定型默认）"
                raise ValueError(msg)
            if self.event_type == "tool_call" and self.output_kind != "tool_call":
                msg = "tool_call 的 output_kind 必须为 tool_call（LF-03 枚举语义钉死）"
                raise ValueError(msg)
        else:
            if is_generated_instance:
                msg = f"{self.event_type} 是确定型事件，不得以 GeneratedEvent 构造"
                raise ValueError(msg)
            if self.event_type == "tool_result":
                if self.output_kind != "tool_result":
                    msg = "tool_result 的 output_kind 必须为 tool_result"
                    raise ValueError(msg)
            elif self.output_kind != "record":
                msg = "确定型事件 output_kind 必须为 record（枚举默认值）"
                raise ValueError(msg)
            if self.event_type != "tool_result" and self.output_hash is not None:
                msg = "确定型事件禁 output_hash（仅 tool_result 为常规例外）"
                raise ValueError(msg)
        if self.event_type == "tool_call":
            if self.call_id != self.uuid_v7:
                msg = "tool_call 的 call_id 必须等于自身 uuid_v7（不引入新 ID 发生器）"
                raise ValueError(msg)
        elif self.event_type == "tool_result":
            if not self.call_id:
                msg = "tool_result 必有非空 call_id（v5.4 配对不变量）"
                raise ValueError(msg)
            if not self.output_hash:
                msg = "tool_result 必有 output_hash（结果内容走对象存储引用）"
                raise ValueError(msg)
        elif self.event_type == "handoff":
            if not self.call_id:
                msg = "handoff 必有非空 call_id（指向触发派发的 tool_call，P20）"
                raise ValueError(msg)
        elif self.call_id is not None:
            msg = "非工具/委派事件 call_id 必须为空"
            raise ValueError(msg)
        return self

    def to_json_dict(self) -> dict[str, JSONValue]:
        """完整 JSON 形态：必有可空字段显式落 null，保证 JCS canonical bytes 稳定。"""
        return self.model_dump(mode="json")


class GeneratedEvent(Event):
    """生成型事件：四元 hash 必有；model="human" + prompt_version="manual" 为人工纠偏形。"""

    input_hash: str
    model: str
    prompt_version: str
    output_hash: str
    thinking_ref: str | None = None


class EventDraft(BaseModel):
    """未落盘形态：hlc / seq / prev_hash 由写入服务补齐（L2，后续切片）。"""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_type: str
    writer_id: str
    uuid_v7: str
    intent: str
    decision: str
    output_kind: str | None = None
    causal_parent_hlc: HLC | None = None
    approval_ref: ApprovalRef | None = None
    call_id: str | None = None
    payload: dict[str, JSONValue] | None = None
    reason_code: str | None = None
    decision_source: str | None = None
    input_hash: str | None = None
    model: str | None = None
    prompt_version: str | None = None
    output_hash: str | None = None
    thinking_ref: str | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        try:
            resolve_event_type(self.event_type)
        except KeyError as exc:
            msg = f"未登记的 event_type: {self.event_type!r}（词表纪律：先登记后使用）"
            raise ValueError(msg) from exc
        if self.output_kind is not None and self.output_kind not in OUTPUT_KINDS:
            msg = f"未登记的 output_kind: {self.output_kind!r}（词表纪律：先登记后使用）"
            raise ValueError(msg)
        return self


def parse_event(raw: dict) -> Event:
    """从原始 JSON dict 解析事件：按注册表 kind 选 Event / GeneratedEvent。

    接受三种键（resolve_event_type）：wire 编号串（"4009"）/规范英文名/历史 alias
    （intermediary_judgment 等）——历史分片重放兼容（批次 A 改名随动）。
    """
    event_type = raw.get("event_type")
    if not isinstance(event_type, str):
        msg = "事件缺少 event_type"
        raise ValueError(msg)
    try:
        spec = resolve_event_type(event_type)
    except KeyError as exc:
        msg = f"未登记的 event_type: {event_type!r}（词表纪律：先登记后使用）"
        raise ValueError(msg) from exc
    cls = GeneratedEvent if spec.kind == "generated" else Event
    return cls.model_validate(raw)
