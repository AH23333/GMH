"""Event / GeneratedEvent / DeterministicEvent / EventDraft / parse_event（L0）。

wire 形态（批次 A，偏移台账-01/02 反向钉死）：
- event_type=词位编号四位补零串（"0001"）；构造时接受三键（编号串/规范英文名/历史
  alias），validator 统一规范化为编号串——历史分片经 parse_event/upcast 自动迁移；
- decision=Decision 对象形 | null（二次 §1.1；JCS 显式落 null）——治理词/被拒动作
  携带，checked 放行事件默认 null；旧 v1 行的 decision 字符串形经 upcast 置 null；

校验规则：
- 生成型（0003/1002/1003/4008/4011）四元 hash 必有（input_hash/model/prompt_version/
  output_hash），构造必须 GeneratedEvent；
- 确定型禁 input_hash/model/prompt_version；output_hash 仅 tool_result(4009) 例外；
- output_kind 封闭枚举：确定型必为 record（默认）；4008=tool_call、4009=tool_result；
  生成型不得为 record；
- call_id：4008=自身 uuid_v7；4009/4010 必有非空（指向配对 4008）；其余必须为空；
- DeterministicEvent（D29）：标记子类，零新增字段——类型面表达二分；
- to_json_dict 显式落 null：causal_parent_hlc / approval_ref / decision（JCS 字节稳定）。
"""

from typing import Self

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from harness.protocol.canonical import JSONValue
from harness.protocol.decision import Decision
from harness.protocol.hlc import HLC
from harness.protocol.refs import ApprovalRef
from harness.protocol.registry import (
    OUTPUT_KINDS,
    resolve_event_type,
)
from harness.protocol.schema import CURRENT_VERSION

#: call_id 规则涉及的词位（wire 编号串；由注册表解析，不硬编码）
C_TOOL_CALL = resolve_event_type("4008").code_str
C_TOOL_RESULT = resolve_event_type("4009").code_str
C_HANDOFF = resolve_event_type("4010").code_str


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
    decision: Decision | None = None
    prev_hash: str
    causal_parent_hlc: HLC | None = None
    approval_ref: ApprovalRef | None = None
    output_kind: str = "record"
    call_id: str | None = None
    payload: dict[str, JSONValue] | None = None
    output_hash: str | None = None  # 确定型仅 tool_result 可用；生成型由子类收紧为必有
    reason_code: str | None = None
    decision_source: str | None = None

    @field_validator("event_type")
    @classmethod
    def _normalize_event_type(cls, value: str) -> str:
        """wire 规范化：编号串/规范名/alias → 四位补零编号串（偏移台账-02）。

        用 field_validator（字段级转换）而非 mode="after" 返回副本——pydantic v2
        在 __init__ 路径不支持 after 校验器返回非 self（会被静默忽略，实测教训）。"""
        try:
            return resolve_event_type(value).code_str
        except KeyError as exc:
            msg = f"未登记的 event_type: {value!r}（词表纪律：先登记后使用）"
            raise ValueError(msg) from exc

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
            if self.event_type == C_TOOL_CALL and self.output_kind != "tool_call":
                msg = "tool_call 的 output_kind 必须为 tool_call（LF-03 枚举语义钉死）"
                raise ValueError(msg)
        else:
            if is_generated_instance:
                msg = f"{self.event_type} 是确定型事件，不得以 GeneratedEvent 构造"
                raise ValueError(msg)
            if self.event_type == C_TOOL_RESULT:
                if self.output_kind != "tool_result":
                    msg = "tool_result 的 output_kind 必须为 tool_result"
                    raise ValueError(msg)
            elif self.output_kind != "record":
                msg = "确定型事件 output_kind 必须为 record（枚举默认值）"
                raise ValueError(msg)
            if self.event_type != C_TOOL_RESULT and self.output_hash is not None:
                msg = "确定型事件禁 output_hash（仅 tool_result 为常规例外）"
                raise ValueError(msg)
        if self.event_type == C_TOOL_CALL:
            if self.call_id != self.uuid_v7:
                msg = "tool_call 的 call_id 必须等于自身 uuid_v7（不引入新 ID 发生器）"
                raise ValueError(msg)
        elif self.event_type == C_TOOL_RESULT:
            if not self.call_id:
                msg = "tool_result 必有非空 call_id（配对不变量）"
                raise ValueError(msg)
            if not self.output_hash:
                msg = "tool_result 必有 output_hash（结果内容走对象存储引用）"
                raise ValueError(msg)
        elif self.event_type == C_HANDOFF:
            if not self.call_id:
                msg = "handoff 必有非空 call_id（指向触发派发的 tool_call）"
                raise ValueError(msg)
        elif self.call_id is not None:
            msg = "非工具/委派事件 call_id 必须为空"
            raise ValueError(msg)
        return self

    def to_json_dict(self) -> dict[str, JSONValue]:
        """完整 JSON 形态：必有可空字段显式落 null，保证 JCS canonical bytes 稳定。"""
        return self.model_dump(mode="json")


class DeterministicEvent(Event):
    """确定型标记子类（D29）：零新增字段——类型面表达二分；运行时权威判定=registry"类"列。"""


class GeneratedEvent(Event):
    """生成型事件：四元 hash 必有；model="human" + prompt_version="manual" 为人工纠偏形。"""

    input_hash: str
    model: str
    prompt_version: str
    output_hash: str
    thinking_ref: str | None = None


class EventDraft(BaseModel):
    """未落盘形态（18 字段）：hlc / seq / prev_hash 由写入服务补齐（W4）。"""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_type: str
    writer_id: str
    uuid_v7: str
    intent: str
    decision: Decision | None = None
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

    @field_validator("event_type")
    @classmethod
    def _normalize_event_type(cls, value: str) -> str:
        """wire 规范化（同 Event；Draft 与 Event 同规则同形态）。"""
        try:
            return resolve_event_type(value).code_str
        except KeyError as exc:
            msg = f"未登记的 event_type: {value!r}（词表纪律：先登记后使用）"
            raise ValueError(msg) from exc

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

    接受三种键（resolve_event_type）：wire 编号串（"4009"）/规范英文名/历史 alias；
    v1 行（英文名 + decision 字符串形）经 validator 自动规范化为 v2 wire 形态。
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
