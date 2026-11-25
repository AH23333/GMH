"""证人：注册表对账（蓝图 §6 草案 v0.7 为金样本）+ 封闭词表纪律。

锚点：event_type 真源 = protocol/registry.py；AUDIT_EVENT_TYPES / REASON_CODES /
DECISION_SOURCES 真源 = protocol/decision.py（架构 5.3 词表唯一真源条款）。
"""

from harness.protocol.decision import (
    AUDIT_EVENT_TYPES,
    DECISION_SOURCES,
    REASON_CODES,
)
from harness.protocol.registry import (
    CALL_ID_REQUIRED_EVENT_TYPES,
    DETERMINISTIC_EVENT_TYPES,
    EVENT_TYPES,
    EVENT_TYPES_BY_CODE,
    GENERATED_EVENT_TYPES,
    OUTPUT_KINDS,
)

#: 蓝图 §6（v0.7）文档即金样本：name → code
GOLDEN: dict[str, int] = {
    "route_decision": 1,
    "assemble_select": 2,
    "intermediary_judgment": 3,
    "compression_requested": 1001,
    "compression_summary": 1002,
    "probe_questions": 1003,
    "warning_unverified": 2001,
    "warning_dissent": 2002,
    "dissent_observed": 2003,
    "blocking_triggered": 2004,
    "user_override": 2005,
    "warning_orphan_result": 2006,
    "pep_denied": 3001,
    "approval_required": 3002,
    "approval_granted": 3003,
    "duplicate_detected": 3004,
    "id_conflict": 3005,
    "commit_rejected": 3006,
    "egress_restarted": 4001,
    "snapshot_discarded": 4002,
    "unit_opened": 4003,
    "unit_closed": 4004,
    "batch_started": 4005,
    "batch_closed": 4006,
    "torn_tail_recovered": 4007,
    "tool_call": 4008,
    "tool_result": 4009,
    "handoff": 4010,
    "worker_report": 4011,
}


def test_golden_parity() -> None:
    assert {name: spec.code for name, spec in EVENT_TYPES.items()} == GOLDEN


def test_twenty_nine_entries_unique_codes() -> None:
    assert len(EVENT_TYPES) == 29
    assert len(EVENT_TYPES_BY_CODE) == 29


def test_kinds_partition() -> None:
    assert GENERATED_EVENT_TYPES == frozenset(
        {"intermediary_judgment", "compression_summary", "probe_questions",
         "tool_call", "worker_report"}
    )
    assert DETERMINISTIC_EVENT_TYPES | GENERATED_EVENT_TYPES == frozenset(EVENT_TYPES)
    assert not DETERMINISTIC_EVENT_TYPES & GENERATED_EVENT_TYPES


def test_audit_whitelist_parity() -> None:
    assert set(AUDIT_EVENT_TYPES) == {
        "pep_denied", "approval_required", "approval_granted",
        "duplicate_detected", "id_conflict", "commit_rejected",
    }
    assert all(t in EVENT_TYPES for t in AUDIT_EVENT_TYPES)
    three_segment = {name for name, spec in EVENT_TYPES.items() if 3000 <= spec.code < 4000}
    assert set(AUDIT_EVENT_TYPES) == three_segment
    assert all(t in DETERMINISTIC_EVENT_TYPES for t in AUDIT_EVENT_TYPES)


def test_output_kinds_vocab() -> None:
    assert OUTPUT_KINDS == ("text", "tool_call", "tool_result", "summary", "thinking", "record")


def test_call_id_required_types() -> None:
    assert CALL_ID_REQUIRED_EVENT_TYPES == frozenset({"tool_call", "tool_result", "handoff"})


def test_reason_codes_vocab() -> None:
    assert REASON_CODES == (
        "core-doc-write",
        "cross-capability-boundary",
        "role-mismatch",
        "writer-mismatch",
        "pdp-timeout-fallback",
        "slider-manual-required",
        "unit-not-closed",
        "approval-rejected",
        "invalid-approval-ref",
    )


def test_decision_sources_vocab() -> None:
    assert DECISION_SOURCES == (
        "rule", "mode", "classifier", "hook", "sandbox", "safety", "human",
    )
