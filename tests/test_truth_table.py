"""证人：真值表全行枚举（构想 6.2 表格为金样本——文档即金样本，v5.4.3）。

行枚举约定：表中 X＝四组合全枚举（结果不变）；—＝不可达单元格
（无派发而有 verdict / 无怀疑而有裁决），按既定原则延伸：
verdict=1 → 证实即阻断；(0,0) 行全组合放行。
"""

import pytest

from harness.governance.warning_engine import (
    TruthTableOutcome,
    evaluate_truth_table,
    result_event_type,
    row_snapshot,
)

#: (claims, suspect, dispatched, verdict, expected)——构想 6.2 全行
GOLDEN_ROWS: list[tuple[int, int, int, int | None, str]] = [
    # (0,0,X,*) → 放行：无人声称、中介不疑，派/裁决均不关心
    (0, 0, 0, None, "pass"),
    (0, 0, 0, 0, "pass"),
    (0, 0, 0, 1, "pass"),
    (0, 0, 1, None, "pass"),
    (0, 0, 1, 0, "pass"),
    (0, 0, 1, 1, "pass"),
    # (1,1,X,*) → 阻断：共识成立（含 dispatched=1, verdict=None 仍阻断，不挂起）
    (1, 1, 0, None, "block"),
    (1, 1, 0, 0, "block"),
    (1, 1, 0, 1, "block"),
    (1, 1, 1, None, "block"),
    (1, 1, 1, 0, "block"),
    (1, 1, 1, 1, "block"),
    # (0,1,0,*) → unverified（verdict=1 不可达单元格按"证实即阻断"延伸）
    (0, 1, 0, None, "unverified"),
    (0, 1, 0, 0, "unverified"),
    (0, 1, 0, 1, "block"),
    # (0,1,1,*) → 派了调查：未回挂起；证实阻断；查无实据 unverified
    (0, 1, 1, None, "pending"),
    (0, 1, 1, 0, "unverified"),
    (0, 1, 1, 1, "block"),
    # (1,0,0,*) → dissent（子声称、中介不认、未派）
    (1, 0, 0, None, "dissent"),
    (1, 0, 0, 0, "dissent"),
    (1, 0, 0, 1, "block"),
    # (1,0,1,*) → 派了调查：未回挂起；证实阻断；查无实据 dissent
    (1, 0, 1, None, "pending"),
    (1, 0, 1, 0, "dissent"),
    (1, 0, 1, 1, "block"),
]


@pytest.mark.parametrize(
    ("claims", "suspect", "dispatched", "verdict", "expected"),
    GOLDEN_ROWS,
)
def test_truth_table_full_rows(
    claims: int, suspect: int, dispatched: int, verdict: int | None, expected: str
) -> None:
    assert evaluate_truth_table(claims, suspect, dispatched, verdict) is TruthTableOutcome(expected)


def test_golden_rows_cover_all_reachable_combinations() -> None:
    """全行枚举完整性：三布尔 × verdict 三态 = 24 行全部显式登记。"""
    assert len(GOLDEN_ROWS) == 24
    seen = {
        (c, s, d, v) for c, s, d, v, _ in GOLDEN_ROWS
    }
    for claims in (0, 1):
        for suspect in (0, 1):
            for dispatched in (0, 1):
                for verdict in (None, 0, 1):
                    assert (claims, suspect, dispatched, verdict) in seen


def test_result_event_type_mapping() -> None:
    """PASS / PENDING 不落结果事件；三警告/阻断态各归其位（2001/2002/2004）。"""
    assert result_event_type(TruthTableOutcome.PASS) is None
    assert result_event_type(TruthTableOutcome.PENDING) is None
    assert result_event_type(TruthTableOutcome.UNVERIFIED) == "warning_unverified"
    assert result_event_type(TruthTableOutcome.DISSENT) == "warning_dissent"
    assert result_event_type(TruthTableOutcome.BLOCK) == "blocking_triggered"


def test_row_snapshot_shape() -> None:
    assert row_snapshot(1, 0, 1, None) == {
        "claims": 1, "suspect": 0, "dispatched": 1, "verdict": None,
    }
