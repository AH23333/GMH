"""证人：注册表↔侧车双向对账（D24/D18）+ 封闭词表纪律。

锚点：event_type 真源=protocol/registry.py（运行时载体）；机读真源=
评审事件表.sidecar.json（D24，评审 §3.1 含"类"列导出，tools/export_sidecar.py）。
改动方向恒为"协议先行、载体随动"（AF-08 运行时侧执行）。
0003 批次 A 随动改名：规范名 generated_output（评审 0003 描述列裁定），
侧车 en=intermediary_judgment 经 EN_ALIASES 映射后对账。
"""

import json
import pathlib

import pytest

from harness.protocol.decision import (
    AUDIT_EVENT_TYPES,
    DECISION_SOURCES,
    REASON_CODES,
)
from harness.protocol.registry import (
    CALL_ID_REQUIRED_EVENT_TYPES,
    DETERMINISTIC_EVENT_TYPES,
    EN_ALIASES,
    EVENT_CODES,
    EVENT_TYPES,
    EVENT_TYPES_BY_CODE,
    EVENT_TYPES_BY_CODE_STR,
    GENERATED_EVENT_TYPES,
    OUTPUT_KINDS,
    ROLES,
    resolve_event_type,
    verify_registry,
)

SIDECAR = (
    pathlib.Path(__file__).resolve().parents[1]
    / "docs" / "整理" / "个人梳理" / "评审事件表.sidecar.json"
)


def _sidecar_words() -> list[dict]:
    return json.loads(SIDECAR.read_text(encoding="utf-8"))["words"]


def test_sidecar_base() -> None:
    words = _sidecar_words()
    assert len(words) == 54
    gen = {w["code"] for w in words if w["kind"] == "generated"}
    assert gen == {"0003", "1002", "1003", "4008", "4011"}  # N4 派生集


def test_registry_matches_sidecar() -> None:
    """载体 ↔ 机读真源逐词对账（en 经 0003 改名映射）。"""
    for w in _sidecar_words():
        spec = resolve_event_type(w["code"])
        assert spec.code_str == w["code"]
        assert spec.zh == w["zh"]
        assert spec.kind == w["kind"]
        expected_en = EN_ALIASES.get(w["en"], w["en"])
        assert spec.en == expected_en, f"{w['code']} en 漂移"
        assert spec.attribution == w["attribution"], f"{w['code']} 归属矩阵漂移"


def test_counts_and_wire_codes() -> None:
    assert len(EVENT_TYPES) == 54
    assert len(EVENT_TYPES_BY_CODE) == 54
    assert len(EVENT_TYPES_BY_CODE_STR) == 54
    assert len(EVENT_CODES) == 54
    assert all(len(c) == 4 for c in EVENT_CODES)  # wire=四位补零串（偏移台账-02）


def test_kinds_partition() -> None:
    assert GENERATED_EVENT_TYPES == frozenset({
        "generated_output", "compression_summary", "probe_questions",
        "tool_call", "worker_report",
    })
    assert DETERMINISTIC_EVENT_TYPES | GENERATED_EVENT_TYPES == frozenset(EVENT_TYPES)
    assert not DETERMINISTIC_EVENT_TYPES & GENERATED_EVENT_TYPES


def test_task_domain_registration() -> None:
    """audit_domain 只在评审明文处登记（§4 task 域：4010-4017、4021）。"""
    task = {c for c in EVENT_CODES if resolve_event_type(c).audit_domain == "task"}
    assert task == {"4010", "4011", "4012", "4013", "4014",
                    "4015", "4016", "4017", "4021"}


def test_verify_registry() -> None:
    verify_registry()  # 号段 6+5+8+14+21 / 编号唯一 / 生成型基数 / 归属行齐备


def test_resolve_three_keys() -> None:
    """统一解析：wire 编号串 / 规范英文名 / 历史 alias 三键皆达同一词条。"""
    by_code = resolve_event_type("0003")
    by_en = resolve_event_type("generated_output")
    by_alias = resolve_event_type("intermediary_judgment")
    assert by_code is by_en is by_alias
    assert by_code.zh == "生成型输出"


def test_audit_whitelist_parity() -> None:
    """A2 扩容：审计出口承载词位集 24 = 编排列 21（orchestrator ●）∪ {3001-3003}。"""
    orchestrator = {
        spec.en for spec in EVENT_TYPES.values()
        if spec.attribution["orchestrator"] == "●"
    }
    actor_audit = {"pep_denied", "approval_required", "approval_granted"}
    assert set(AUDIT_EVENT_TYPES) == orchestrator | actor_audit
    assert len(AUDIT_EVENT_TYPES) == 24
    assert all(t in EVENT_TYPES for t in AUDIT_EVENT_TYPES)


def test_output_kinds_vocab() -> None:
    assert OUTPUT_KINDS == ("text", "tool_call", "tool_result", "summary", "thinking", "record")


def test_call_id_required_types() -> None:
    assert CALL_ID_REQUIRED_EVENT_TYPES == frozenset({"tool_call", "tool_result", "handoff"})


def test_reason_codes_vocab() -> None:
    """A2/A6 迁移后全集=二次 §5.1 迁移表（role-mismatch→no-such-domain、
    approval-rejected 移除→3013 词位、unit-not-closed 移除、+budget-exhausted/writer-suspended）。"""
    assert set(REASON_CODES) == {
        "core-doc-write", "cross-capability-boundary", "slider-manual-required",
        "writer-mismatch", "invalid-approval-ref", "pdp-timeout-fallback",
        "no-such-domain", "budget-exhausted", "writer-suspended",
    }
    assert "approval-rejected" not in REASON_CODES
    assert "role-mismatch" not in REASON_CODES
    assert "unit-not-closed" not in REASON_CODES


def test_decision_sources_vocab() -> None:
    assert DECISION_SOURCES == (
        "rule", "mode", "classifier", "hook", "sandbox", "safety", "human",
    )


def test_roles_match_sidecar_columns() -> None:
    assert ROLES == ("common", "intermediary", "sub", "investigator", "orchestrator")


@pytest.mark.parametrize("code", ["0003", "1002", "1003", "4008", "4011"])
def test_generated_kind_double(code: str) -> None:
    spec = resolve_event_type(code)
    assert spec.kind == "generated"
    assert spec.en in GENERATED_EVENT_TYPES
