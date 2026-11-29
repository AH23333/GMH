"""PEP：策略执行点（L4，架构 7.2 双入口流程图；蓝图 §9）。

- check（checked 路径前置判定）：
  1. 会话 writer 必须已注册（未注册＝装配错误，KeyError，非策略拒绝）；
  2. writer 绑定（架构 v5.1.3 H3）：event.writer_id != session.writer_id →
     deny（reason_code="writer-mismatch"），经审计路径落 pep_denied——
     拒绝由 PEP 自身留痕，不存在"返回错误但零审计痕迹"（架构 v5.2 H3）；
  3. approval_ref 前置校验（架构 8.3 审批流）：事件带 approval_ref 时
     不走 PDP，改经 grant_lookup 验证 granted_id 是否为有效且未消费的
     approval_granted；有效 → allow（decision_source="human"，批准即
     人工判定）；无效（伪造 / 已消费 / lookup 未装配）→ deny
     （reason_code="invalid-approval-ref"，fail-closed：宁可拒绝不放过）；
  4. PDP 判定：actor=session.writer_id / action="write_event" /
      resource=event_type；deny → pep_denied；approval_required → 当刻立即落
      approval_required（架构 7.2：不落则等待期崩溃让待批凭空消失）；
- audit（审计出口）：仅 AUDIT_EVENT_TYPES（架构 7.2 WL2，白名单外抛）；
- 审计出口（AuditSink）由 EventWriteService 实现并后期绑定
  （bind_audit_sink），解 PEP↔EWS 构造环；出口未绑定即拒绝落审计事件
  （RuntimeError，fail-closed：零审计拒绝路径不允许存在）；
- PEP 判定映射（评审 §7 接回清单：PDP 判定入参按域表映射）：事件写入
  判定 = (actor=会话 writer, action=权限字母, resource=域)——映射真源
  protocol/domains.py event_judgement（词→(字母, 域)，未映射词默认
  (w, self)）；后续 git 写 / 解引用读判定接入时扩展映射。
"""

from typing import Protocol

from harness.governance.pdp import PDP
from harness.protocol.canonical import JSONValue
from harness.protocol.decision import AUDIT_EVENT_TYPES, Decision
from harness.protocol.domains import event_judgement
from harness.protocol.event import EventDraft
from harness.protocol.registry import resolve_event_type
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


class GrantLookup(Protocol):
    """批准有效性查询：granted_id 是否为有效且未消费的 approval_granted。

    一次性消费语义：原操作已带该 ref 落盘 → 复用同 ref 的后续提交判无效
    （防批准引用重放）。实现由 bootstrap 注入（扫事件流）。
    """

    def __call__(self, granted_id: str) -> bool: ...


class PEP:
    """策略执行点：判定 + 审计留痕（主进程单例，蓝图 §4）。"""

    def __init__(
        self,
        pdp: PDP,
        writer_registry: WriterRegistry,
        grant_lookup: GrantLookup | None = None,
    ) -> None:
        self._pdp = pdp
        self._writer_registry = writer_registry
        self._grant_lookup = grant_lookup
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
        if event.approval_ref is not None:
            decision = self._check_approval_ref(event, session)
            if decision.result != "allow":
                self._emit_denial(event, session, decision)
            return decision
        letter, domain = event_judgement(event.event_type)
        decision = self._pdp.decide(
            actor=session.writer_id,
            action=letter,
            resource=domain,
        )
        if decision.result == "deny":
            self._emit_denial(event, session, decision)
        elif decision.result == "approval_required":
            self._emit(
                "3002",
                {
                    "session_id": session.session_id,
                    "actor": session.writer_id,
                    "action": letter,
                    "resource": domain,
                    "event_type": event.event_type,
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
        """审计事件出口：仅 AUDIT_EVENT_TYPES（架构 7.2 WL2，白名单外抛）。

        event_type 接受三键（编号串/规范名/alias）——统一 resolve 后按规范名过
        白名单并下发（A 线 wire=编号串，出口处规范化一次）。"""
        try:
            canonical_en = resolve_event_type(event_type).en
        except KeyError as exc:
            msg = f"白名单外事件 {event_type!r} 不得跳过 PEP（架构 7.2 WL2）"
            raise ValueError(msg) from exc
        if canonical_en not in AUDIT_EVENT_TYPES:
            msg = f"白名单外事件 {event_type!r} 不得跳过 PEP（架构 7.2 WL2）"
            raise ValueError(msg)
        sink = self._audit_sink
        if sink is None:
            msg = (
                "PEP 审计出口未绑定（bind_audit_sink）；"
                "拒绝零审计拒绝路径（架构 v5.2 H3）"
            )
            raise RuntimeError(msg)
        sink.append_event_audit(canonical_en, payload, session)

    def _check_approval_ref(
        self, event: EventDraft, session: SessionContext
    ) -> Decision:
        """approval_ref 前置校验（架构 8.3）：有效批准放行，其余 fail-closed。"""
        ref = event.approval_ref
        if ref is None:  # pragma: no cover - 调用方保证非空
            decision = Decision(
                result="deny", reason_code="invalid-approval-ref", decision_source="rule"
            )
            return decision
        lookup = self._grant_lookup
        if lookup is not None and lookup(ref.granted_id):
            return Decision(
                result="allow",
                decision_source="human",
                notes=(
                    f"原操作经批准执行（approval_ref={ref.required_id[:8]}…/"
                    f"{ref.granted_id[:8]}…，架构 8.3）"
                ),
            )
        return Decision(
            result="deny",
            reason_code="invalid-approval-ref",
            decision_source="rule",
            notes=(
                "approval_ref 无效或已消费"
                + ("（grant_lookup 未装配）" if lookup is None else "")
                + "（架构 8.3 一次性消费，fail-closed）"
            ),
        )

    def _emit_denial(
        self, event: EventDraft, session: SessionContext, decision: Decision
    ) -> None:
        letter, domain = event_judgement(event.event_type)
        self._emit(
            "3001",
            {
                "session_id": session.session_id,
                "actor": session.writer_id,
                "action": letter,
                "resource": domain,
                "event_type": event.event_type,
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
