"""WarningEngine 真值表（L4，v5.4.3 实现形态）。

真值表是对情况的描述（决策规格），不是数据结构——本模块即查表函数本体：

- 输入三语义值：`claims`（报告者自标，worker_report payload）、`suspect`（中介 0003
  payload，每报必落）、`派`＝派生事实（日志中存在指向调查 worker 的 handoff，"是否派过"
  是查询不是记录）、`verdict`（调查 worker_report payload 自标）；
- 行选择纯代码（`decision_source="rule"`），与 PEP/PDP 同构：语义判断的*产生*是
  生成型事件，判断的*使用*是确定性代码；
- 结果事件（2001/2002/2004）payload 带**行快照** `(claims, suspect, 派, verdict)`，
  一条 grep 回答"走的哪行、依据谁的判断"；
- (0,0) 放行不落结果事件（"为什么放行"由 suspect=0 承担）；挂起（pending）也不落。
"""

from enum import StrEnum
from typing import Final

import uuid_utils

from harness.protocol.event import EventDraft
from harness.session import SessionContext
from harness.versioning.event_write_service import EventWriteService


class TruthTableOutcome(StrEnum):
    PASS = "pass"
    PENDING = "pending"
    UNVERIFIED = "unverified"
    DISSENT = "dissent"
    BLOCK = "block"


#: 结果事件映射：PASS/PENDING 不落结果事件（构想 6.2 实现形态）
_RESULT_EVENT_TYPES: Final[dict[TruthTableOutcome, str | None]] = {
    TruthTableOutcome.PASS: None,
    TruthTableOutcome.PENDING: None,
    TruthTableOutcome.UNVERIFIED: "2001",
    TruthTableOutcome.DISSENT: "2002",
    TruthTableOutcome.BLOCK: "2004",
}


def evaluate_truth_table(
    claims: int, suspect: int, dispatched: int, verdict: int | None
) -> TruthTableOutcome:
    """构想 6.2 全行。claims / suspect / dispatched 取 0|1；verdict 取 0|1|None（未回）。

    判定顺序：
    1. claims=1 且 suspect=1 → 阻断（共识成立；dispatched/verdict 不改变结果）；
    2. (0,0) → 放行（X 列全不关心）；
    3. 派了调查未回（dispatched=1 且 verdict=None）→ 挂起（沿用 unverified 挂起，无新状态）；
    4. verdict=1 → 阻断（调查证实）；
    5. suspect=1 → unverified；否则（claims=1 且 suspect=0）→ dissent。
    """
    if claims and suspect:
        return TruthTableOutcome.BLOCK
    if not claims and not suspect:
        return TruthTableOutcome.PASS
    if dispatched and verdict is None:
        return TruthTableOutcome.PENDING
    if verdict == 1:
        return TruthTableOutcome.BLOCK
    if suspect:
        return TruthTableOutcome.UNVERIFIED
    return TruthTableOutcome.DISSENT


def result_event_type(outcome: TruthTableOutcome) -> str | None:
    """结果事件类型；None＝不落结果事件（pass 放行 / pending 挂起）。"""
    return _RESULT_EVENT_TYPES[outcome]


def row_snapshot(
    claims: int, suspect: int, dispatched: int, verdict: int | None
) -> dict[str, int | None]:
    """行快照：随结果事件 payload 落盘，一条 grep 回答"走的哪行、依据谁的判断"。"""
    return {"claims": claims, "suspect": suspect, "dispatched": dispatched, "verdict": verdict}


def emit_truth_table_result(
    ews: EventWriteService,
    session: SessionContext,
    *,
    claims: int,
    suspect: int,
    dispatched: int,
    verdict: int | None,
    evidence_refs: tuple[str, ...] = (),
) -> str | None:
    """DM-06 产线接线（H-H2）：评估+落结果事件一体——2xxx 从"会查行"到"会产事件"。

    - 落账人=当前会话 writer（2001/2002/2004 归属 ●×4=各角色自落，A7 路由）；
    - PASS/PENDING 不落结果事件（模块头约定），返回 None；
    - payload 契约（二次 §3.4）：truth_table_row={kind, count, evidence_refs[]}
      +行快照四值——一条 grep 回答"走的哪行、依据谁的判断"；
    - 消费面=中介判断流（run 链路扩展，后续批次接线）。
    """
    outcome = evaluate_truth_table(claims, suspect, dispatched, verdict)
    event_type = result_event_type(outcome)
    if event_type is None:
        return None
    draft = EventDraft(
        event_type=event_type,
        writer_id=session.writer_id,
        uuid_v7=str(uuid_utils.uuid7()),
        intent=f"truth-table {outcome.value}",
        payload={
            "truth_table_row": {
                "kind": outcome.value,
                "count": 1,
                "evidence_refs": list(evidence_refs),
                **row_snapshot(claims, suspect, dispatched, verdict),
            }
        },
    )
    receipt = ews.append_event_checked(draft, session)
    return receipt.affected_event_ids[0]
