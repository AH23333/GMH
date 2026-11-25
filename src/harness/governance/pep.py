"""PEP：策略执行点（L4，架构 7.2 双入口流程图；蓝图 §9）。

- check（checked 路径前置判定）：
  1. 会话 writer 必须已注册（未注册＝装配错误，KeyError，非策略拒绝）；
  2. writer 绑定（架构 v5.1.3 H3）：event.writer_id != session.writer_id →
     deny（reason_code="writer-mismatch"），经审计路径落 pep_denied——
     拒绝由 PEP 自身留痕，不存在"返回错误但零审计痕迹"（架构 v5.2 H3）；
  3. PDP 判定：actor=session.writer_id / action="write_event" /
     resource=event_type；deny → pep_denied；approval_required → 当刻立即落
     approval_required（架构 7.2：不落则等待期崩溃让待批凭空消失）；
- audit（审计出口）：仅 AUDIT_EVENT_TYPES（架构 7.2 WL2，白名单外抛）；
- 审计出口（AuditSink）由 EventWriteService 实现并后期绑定
  （bind_audit_sink），解 PEP↔EWS 构造环；出口未绑定即拒绝落审计事件
  （RuntimeError，fail-closed：零审计拒绝路径不允许存在）；
- PEP 判定的映射钉死：事件写入判定 = (actor=会话 writer, action="write_event",
  resource=event_type)；后续 git 写 / 解引用读判定接入时扩展 action 词表。
"""

from typing import Protocol

from harness.governance.pdp import PDP
from harness.protocol.canonical import JSONValue
from harness.protocol.decision import AUDIT_EVENT_TYPES, Decision
from harness.protocol.event import EventDraft
from harness.session import SessionContext
from harness.substrate.writer_registry import WriterRegistry


class AuditSink(Protocol):
    """审计事件落盘出口（EventWriteService.append_event_audit 实现）。"""

    def append_event_audit(
        self,
        event_type: str,
        payload: dict[str, JSONValue],
        session: SessionContext,
    ) -> object: ...


class PEP:
    """策略执行点：判定 + 审计留痕（主进程单例，蓝图 §4）。"""

    def __init__(self, pdp: PDP, writer_registry: WriterRegistry) -> None:
        self._pdp = pdp
        self._writer_registry = writer_registry
        self._audit_sink: AuditSink | None = None

    def bind_audit_sink(self, sink: AuditSink) -> None:
        """绑定审计出口（bootstrap 装配序：PEP 构造 → EWS 构造 → 回绑）。"""
        self._audit_sink = sink

    def check(self, event: EventDraft, session: SessionContext) -> Decision:
        """checked 路径前置判定：allow 才放行；拒绝经审计路径留痕。"""
        self._writer_registry.get(session.writer_id)  # 未注册 → KeyError（装配错误）
        if event.writer_id != session.writer_id:
            decision = Decision(
                result="deny",
                reason_code="writer-mismatch",
                decision_source="rule",
                notes=(
                    f"event.writer_id={event.writer_id!r} 与会话注册 "
                    f"{session.writer_id!r} 不符（架构 v5.1.3 H3 writer 绑定）"
                ),
            )
            self._emit_denial(event, session, decision)
            return decision
        decision = self._pdp.decide(
            actor=session.writer_id,
            action="write_event",
            resource=event.event_type,
        )
        if decision.result == "deny":
            self._emit_denial(event, session, decision)
        elif decision.result == "approval_required":
            self._emit(
                "approval_required",
                {
                    "session_id": session.session_id,
                    "actor": session.writer_id,
                    "action": "write_event",
                    "resource": event.event_type,
                    "event_uuid_v7": event.uuid_v7,
                    "reason_code": decision.reason_code,
                    "decision_source": decision.decision_source,
                },
                session,
            )
        return decision

    def audit(
        self,
        event_type: str,
        payload: dict[str, JSONValue],
        session: SessionContext,
    ) -> None:
        """审计事件出口：仅 AUDIT_EVENT_TYPES（架构 7.2 WL2，白名单外抛）。"""
        if event_type not in AUDIT_EVENT_TYPES:
            msg = f"白名单外事件 {event_type!r} 不得跳过 PEP（架构 7.2 WL2）"
            raise ValueError(msg)
        sink = self._audit_sink
        if sink is None:
            msg = (
                "PEP 审计出口未绑定（bind_audit_sink）；"
                "拒绝零审计拒绝路径（架构 v5.2 H3）"
            )
            raise RuntimeError(msg)
        sink.append_event_audit(event_type, payload, session)

    def _emit_denial(
        self, event: EventDraft, session: SessionContext, decision: Decision
    ) -> None:
        self._emit(
            "pep_denied",
            {
                "session_id": session.session_id,
                "actor": session.writer_id,
                "action": "write_event",
                "resource": event.event_type,
                "event_writer_id": event.writer_id,
                "event_uuid_v7": event.uuid_v7,
                "reason_code": decision.reason_code,
                "decision_source": decision.decision_source,
            },
            session,
        )

    def _emit(
        self,
        event_type: str,
        payload: dict[str, JSONValue],
        session: SessionContext,
    ) -> None:
        self.audit(event_type, payload, session)
