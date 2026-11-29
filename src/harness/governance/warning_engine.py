"""WarningEngine 真值表（L4，v5.4.3 实现形态）。

真值表是对情况的描述（决策规格），不是数据结构——本模块即查表函数本体：

- 输入三语义值：`claims`（报告者自标，worker_report payload）、`suspect`（中介
  0003 payload，每报必落）、`派`＝派生事实（日志中存在指向调查 worker 的
  handoff，"是否派过"是查询不是记录）、`verdict`（调查 worker_report payload
  自标）；
- 行选择纯代码（`decision_source="rule"`），与 PEP/PDP 同构：语义判断的*产生*是
  生成型事件，判断的*使用*是确定性代码；
- 结果事件（2001/2002/2004）payload 带**行快照** `(claims, suspect, 派, verdict)`，
  一条 grep 回答"走的哪行、依据谁的判断"；
- (0,0) 放行不落结果事件（"为什么放行"由 suspect=0 承担）；挂起（pending）也不落。

中介判断流（批次⑤b2 消费面协议——评审 §4 L324「证据结论→真值表」/L327
「真值表消费在中介账上」；四次矩阵 warning_engine 行「0003 输出文本→真值表
四值映射协议」）：

- 触发判据：本回合装配选中集（0002 selected_uuids）含**未处理** 4011 汇报
  （未处理=不存在 0003 payload.report_id 指向它；「每报必落一条」即每份
  汇报恰一条带 suspect 的处理 0003）——`pending_report_uuid`；
- 四值收集 `collect_truth_values`：claims=汇报 payload.claims.claims_issue
  （0|1；缺省=0——言语行为缺失即未声称，不替报告者补写；非法值 ValueError
  fail-closed）；dispatched=汇报所属 4010 委托线别=="investigate"（"派"=
  派生事实：调查 handoff 在案即 1，line 缺省视为 delegate=0）；verdict=仅
  调查线汇报读 payload.claims.evidence_verdict（0|1；缺省=None 未回；非法
  值 ValueError），委派线恒 None；
- suspect 来源=中介 0003 输出文本的结构化判定块（解析协议在 agent_loop
  `parse_suspect_block`；解析失败保守取 1——「为什么放行由 suspect=0 承担」），
  必落 0003 payload（suspect+report_id 两键）；
- 评估触发器确定性：中介判断事件落盘→评估（AgentLoop step_model 内
  emit_truth_table_result）；调查 worker_report 落盘→再评估（调查汇报即
  下一份未处理 4011，下一回合进同一协议）。
"""

from enum import StrEnum
from typing import Final

import uuid_utils

from harness.protocol.event import Event, EventDraft
from harness.session import SessionContext
from harness.versioning.event_write_service import EventWriteService
from harness.versioning.query_service import QueryService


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


def pending_report_uuid(
    query: QueryService, selected_uuids: tuple[str, ...]
) -> str | None:
    """判断回合判据（批次⑤b2 拍板④）：选中集含未处理 4011 → 处理目标。

    未处理=不存在 0003 payload.report_id 指向它（「每报必落一条」的
    exactly-once 守卫）；选中序=全序旧→新，取**最新**未处理者（与装配
    尾优先一致）。无未处理 4011 → None（非判断回合）。
    """
    events = query.ordered_events()
    by_uuid = {event.uuid_v7: event for event in events}
    processed = {
        str((event.payload or {}).get("report_id") or "")
        for event in events
        if event.event_type == "0003"
    }
    for event_uuid in reversed(selected_uuids):
        event = by_uuid.get(event_uuid)
        if (
            event is not None
            and event.event_type == "4011"
            and event_uuid not in processed
        ):
            return event_uuid
    return None


def collect_truth_values(
    query: QueryService, report: Event, suspect: int
) -> tuple[int, int, int | None]:
    """四值收集（真值表输入各归其主；suspect 已由 0003 判定块给出）。

    返回 (claims, dispatched, verdict)：
    - claims：汇报 payload.claims.claims_issue（0|1；缺省=0——言语行为缺失
      即未声称；非法值 ValueError fail-closed）；
    - dispatched：汇报所属 4010 委托线别=="investigate"（"派"=派生事实：
      调查 handoff 在案即 1；line 缺省=delegate→0）；
    - verdict：仅调查线汇报读 payload.claims.evidence_verdict（0|1|缺省
      =None 未回；非法值 ValueError）；委派线恒 None。
    """
    claims_dict = report.payload.get("claims") if report.payload else None
    if claims_dict is not None and not isinstance(claims_dict, dict):
        msg = f"4011 {report.uuid_v7} claims 载荷非对象（schema 违例 fail-closed）"
        raise ValueError(msg)
    raw_claims = claims_dict.get("claims_issue") if claims_dict else None
    if raw_claims is None:
        claims = 0
    elif type(raw_claims) is int and raw_claims in (0, 1):
        claims = raw_claims
    else:
        msg = f"4011 {report.uuid_v7} claims_issue 非法值 {raw_claims!r}（0|1 fail-closed）"
        raise ValueError(msg)
    delegation_id = str((report.payload or {}).get("delegation_id") or "")
    dispatched = 0
    verdict: int | None = None
    if delegation_id:
        for event in query.ordered_events():
            if event.event_type == "4010" and event.uuid_v7 == delegation_id:
                if str((event.payload or {}).get("line") or "delegate") == "investigate":
                    dispatched = 1
                break
    if dispatched:
        raw_verdict = claims_dict.get("evidence_verdict") if claims_dict else None
        if raw_verdict is None:
            verdict = None
        elif type(raw_verdict) is int and raw_verdict in (0, 1):
            verdict = raw_verdict
        else:
            msg = (
                f"4011 {report.uuid_v7} evidence_verdict 非法值 {raw_verdict!r}"
                "（0|1|缺省 fail-closed）"
            )
            raise ValueError(msg)
    return claims, dispatched, verdict
