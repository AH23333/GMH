"""证人：Event / GeneratedEvent schema 校验规则（构想 3.2 + 蓝图 §5）。

覆盖：生成型四元 hash 必有；确定型 output_hash 仅 tool_result 例外；
call_id 三规则；output_kind 枚举与 record 默认；payload 容器；
pydantic 对 stdlib frozen dataclass HLC 的 dict→实例校验（P2 对象形）；
refuse-newer；explicit null 序列化；JCS 字节稳定。
"""

import pytest
from pydantic import ValidationError

from harness.protocol.canonical import jcs_bytes
from harness.protocol.event import Event, EventDraft, GeneratedEvent, parse_event
from harness.protocol.hlc import HLC
from harness.protocol.schema import CURRENT_VERSION, SchemaVersionError, upcast_line

UUID_A = "01900000-0000-7000-8000-000000000001"
UUID_B = "01900000-0000-7000-8000-000000000002"
ZERO_HASH = "0" * 64


def det_raw(**overrides) -> dict:
    base: dict = {
        "schema_version": CURRENT_VERSION,
        "event_type": "route_decision",
        "hlc": {"wall_ms": 100, "logical": 0},
        "seq": 1,
        "writer_id": "main",
        "uuid_v7": UUID_A,
        "intent": "test-intent",
        "decision": "rule-x",
        "prev_hash": ZERO_HASH,
        "causal_parent_hlc": None,
        "approval_ref": None,
        "output_kind": "record",
        "call_id": None,
        "payload": None,
        "output_hash": None,
        "reason_code": None,
        "decision_source": None,
    }
    base.update(overrides)
    return base


def gen_raw(**overrides) -> dict:
    base: dict = {
        "schema_version": CURRENT_VERSION,
        "event_type": "worker_report",
        "hlc": {"wall_ms": 100, "logical": 0},
        "seq": 1,
        "writer_id": "worker-1",
        "uuid_v7": UUID_B,
        "intent": "report",
        "decision": "summary-of-judgment",
        "prev_hash": ZERO_HASH,
        "causal_parent_hlc": {"wall_ms": 90, "logical": 3},
        "approval_ref": None,
        "output_kind": "text",
        "call_id": None,
        "payload": {"claims_issue": 0},
        "output_hash": "e" * 64,
        "reason_code": None,
        "decision_source": None,
        "input_hash": "1" * 64,
        "model": "test-model",
        "prompt_version": "2" * 64,
        "thinking_ref": None,
    }
    base.update(overrides)
    return base


def test_pydantic_accepts_stdlib_frozen_dataclass_hlc() -> None:
    event = Event(**det_raw())
    assert event.hlc == HLC(100, 0)
    assert event.causal_parent_hlc is None


def test_deterministic_round_trip_and_explicit_nulls() -> None:
    event = Event(**det_raw())
    dumped = event.to_json_dict()
    assert dumped["causal_parent_hlc"] is None
    assert dumped["approval_ref"] is None
    assert dumped["schema_version"] == CURRENT_VERSION
    assert parse_event(dumped) == event


def test_causal_parent_hlc_dict_to_instance() -> None:
    event = Event(**det_raw(causal_parent_hlc={"wall_ms": 90, "logical": 3}))
    assert event.causal_parent_hlc == HLC(90, 3)
    assert event.to_json_dict()["causal_parent_hlc"] == {"wall_ms": 90, "logical": 3}


def test_unknown_event_type_rejected() -> None:
    with pytest.raises(ValidationError, match="未登记的 event_type"):
        Event(**det_raw(event_type="bogus_type"))


def test_extra_field_forbidden() -> None:
    with pytest.raises(ValidationError):
        Event(**det_raw(bogus="x"))


def test_deterministic_output_kind_must_be_record() -> None:
    with pytest.raises(ValidationError, match="record"):
        Event(**det_raw(output_kind="text"))


def test_deterministic_forbids_output_hash_except_tool_result() -> None:
    with pytest.raises(ValidationError, match="tool_result"):
        Event(**det_raw(event_type="warning_unverified", output_hash="a" * 64))


def test_tool_result_requires_call_id_and_output_hash() -> None:
    with pytest.raises(ValidationError, match="call_id"):
        Event(**det_raw(event_type="tool_result", output_kind="tool_result", output_hash="a" * 64))
    with pytest.raises(ValidationError, match="output_hash"):
        Event(**det_raw(event_type="tool_result", output_kind="tool_result", call_id=UUID_A))
    ok = Event(**det_raw(event_type="tool_result", output_kind="tool_result",
                         call_id=UUID_A, output_hash="a" * 64))
    assert ok.output_kind == "tool_result"


def test_tool_result_output_kind_must_be_tool_result() -> None:
    with pytest.raises(ValidationError, match="output_kind 必须为 tool_result"):
        Event(**det_raw(event_type="tool_result", call_id=UUID_A, output_hash="a" * 64,
                        output_kind="record"))


def test_handoff_requires_call_id() -> None:
    with pytest.raises(ValidationError, match="handoff"):
        Event(**det_raw(event_type="handoff"))
    ok = Event(**det_raw(event_type="handoff", call_id=UUID_A))
    assert ok.event_type == "handoff"


def test_non_tool_event_call_id_must_be_empty() -> None:
    with pytest.raises(ValidationError, match="call_id"):
        Event(**det_raw(call_id=UUID_A))


def test_tool_call_call_id_equals_own_uuid() -> None:
    ok = GeneratedEvent(**gen_raw(
        event_type="tool_call",
        writer_id="main",
        uuid_v7=UUID_A,
        output_kind="tool_call",
        call_id=UUID_A,
        payload=None,
    ))
    assert ok.call_id == UUID_A
    with pytest.raises(ValidationError, match="uuid_v7"):
        GeneratedEvent(**gen_raw(
            event_type="tool_call",
            writer_id="main",
            uuid_v7=UUID_A,
            output_kind="tool_call",
            call_id=UUID_B,
            payload=None,
        ))


def test_tool_call_output_kind_must_be_tool_call() -> None:
    """LF-03：tool_call 是生成型但 output_kind 强制 tool_call（枚举语义不漂移）。

    生成型分支只查 != record 时，tool_call 可带 output_kind="text" 落盘。
    """
    with pytest.raises(ValidationError, match="tool_call"):
        GeneratedEvent(**gen_raw(
            event_type="tool_call",
            writer_id="main",
            uuid_v7=UUID_A,
            output_kind="text",
            call_id=UUID_A,
            payload=None,
        ))
    ok = GeneratedEvent(**gen_raw(
        event_type="tool_call",
        writer_id="main",
        uuid_v7=UUID_A,
        output_kind="tool_call",
        call_id=UUID_A,
        payload=None,
    ))
    assert ok.output_kind == "tool_call"


def test_generated_non_tool_event_call_id_must_be_empty() -> None:
    """LF-04：生成型非工具/委派事件 call_id 必须为空（规则两分支共用）。"""
    with pytest.raises(ValidationError, match="call_id"):
        GeneratedEvent(**gen_raw(call_id=UUID_A))
    ok = GeneratedEvent(**gen_raw())
    assert ok.call_id is None


def test_generated_type_requires_generated_event_class() -> None:
    with pytest.raises(ValidationError, match="GeneratedEvent"):
        Event(**det_raw(event_type="worker_report", output_kind="text"))


def test_deterministic_type_rejects_generated_event_class() -> None:
    with pytest.raises(ValidationError, match="确定型"):
        GeneratedEvent(**gen_raw(
            event_type="route_decision",
            output_kind="record",
            payload=None,
            input_hash="1" * 64,
            model="test-model",
            prompt_version="2" * 64,
            output_hash="a" * 64,
        ))


def test_generated_four_hashes_required() -> None:
    raw = gen_raw()
    for field in ("input_hash", "model", "prompt_version", "output_hash"):
        missing = {k: v for k, v in raw.items() if k != field}
        with pytest.raises(ValidationError):
            GeneratedEvent(**missing)


def test_generated_output_kind_must_not_be_record() -> None:
    with pytest.raises(ValidationError, match="record"):
        GeneratedEvent(**gen_raw(output_kind="record"))


def test_generated_round_trip() -> None:
    event = GeneratedEvent(**gen_raw(thinking_ref="f" * 64))
    dumped = event.to_json_dict()
    assert dumped["thinking_ref"] == "f" * 64
    assert dumped["hlc"] == {"wall_ms": 100, "logical": 0}
    parsed = parse_event(dumped)
    assert isinstance(parsed, GeneratedEvent)
    assert parsed == event


def test_payload_container_accepted() -> None:
    event = Event(**det_raw(payload={"suspect": 1}))
    assert event.payload == {"suspect": 1}
    assert event.to_json_dict()["payload"] == {"suspect": 1}
    assert Event(**det_raw(payload=None)).payload is None


def test_output_kind_closed_vocab() -> None:
    with pytest.raises(ValidationError, match="output_kind"):
        Event(**det_raw(output_kind="bogus_kind"))


def test_jcs_bytes_stable_across_construction() -> None:
    a = Event(**det_raw())
    b = Event(**det_raw(seq=1))
    assert jcs_bytes(a.to_json_dict()) == jcs_bytes(b.to_json_dict())
    c = Event(**det_raw(seq=2))
    assert jcs_bytes(a.to_json_dict()) != jcs_bytes(c.to_json_dict())


def test_refuse_newer_schema_version() -> None:
    with pytest.raises(SchemaVersionError, match="refuse-newer"):
        upcast_line({"schema_version": CURRENT_VERSION + 1})
    with pytest.raises(SchemaVersionError):
        upcast_line({"schema_version": 0})
    with pytest.raises(SchemaVersionError):
        upcast_line({})
    assert upcast_line({"schema_version": 1}) == {"schema_version": 1}


def test_event_draft_validates_event_type() -> None:
    with pytest.raises(ValidationError, match="未登记的 event_type"):
        EventDraft(
            event_type="bogus_type",
            writer_id="main",
            uuid_v7=UUID_A,
            intent="i",
            decision="d",
        )
    draft = EventDraft(
        event_type="route_decision",
        writer_id="main",
        uuid_v7=UUID_A,
        intent="i",
        decision="d",
    )
    assert draft.output_kind is None  # 由写入服务按注册表 kind 定默认
