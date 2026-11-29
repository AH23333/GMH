"""PEP 证人：双入口语义 + writer 绑定 + 零审计拒绝 fail-closed（架构 7.2 / v5.2 H3）。

Stubs 注入 PDP 与审计出口；真实 EWS 集成见 test_event_write_service.py。
"""

import pytest
import uuid_utils

from harness.governance.pep import PEP
from harness.protocol.canonical import JSONValue
from harness.protocol.decision import Decision
from harness.protocol.event import EventDraft
from harness.session import SessionContext
from harness.substrate.writer_registry import WriterRegistry, WriterSpec


def _registry() -> WriterRegistry:
    registry = WriterRegistry()
    for writer_id in ("intermediary", "worker-a"):
        registry.register(
            WriterSpec(
                writer_id=writer_id,
                shard_path=f"events/{writer_id}.jsonl",
                permission_domain="main",
            )
        )
    return registry


def _draft(writer_id: str = "intermediary", event_type: str = "0001") -> EventDraft:
    return EventDraft(
        event_type=event_type,
        writer_id=writer_id,
        uuid_v7=str(uuid_utils.uuid7()),
        intent="test-intent",
    )


def _session(writer_id: str = "intermediary") -> SessionContext:
    return SessionContext(session_id="sess-1", writer_id=writer_id)


class StubPDP:
    def __init__(self, decision: Decision) -> None:
        self.decision = decision
        self.calls: list[tuple[str, str, str]] = []

    def decide(
        self,
        actor: str,
        action: str,
        resource: str,
        view_ref: str | None = None,
    ) -> Decision:
        self.calls.append((actor, action, resource))
        return self.decision


class RecordingSink:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, JSONValue], SessionContext]] = []

    def append_event_audit(
        self,
        event_type: str,
        payload: dict[str, JSONValue],
        session: SessionContext,
    ) -> object:
        self.calls.append((event_type, payload, session))
        return None


def _pep(pdp: StubPDP, sink: RecordingSink | None = None) -> PEP:
    pep = PEP(pdp, _registry())
    if sink is not None:
        pep.bind_audit_sink(sink)
    return pep


def test_allow_no_audit_emitted() -> None:
    pdp = StubPDP(Decision(result="allow", decision_source="rule"))
    sink = RecordingSink()
    decision = _pep(pdp, sink).check(_draft(), _session())
    assert decision.result == "allow"
    assert sink.calls == []
    assert pdp.calls == [("intermediary", "w", "self")]


def test_deny_emits_pep_denied_with_payload() -> None:
    pdp = StubPDP(
        Decision(
            result="deny",
            reason_code="cross-capability-boundary",
            decision_source="rule",
        )
    )
    sink = RecordingSink()
    draft = _draft()
    decision = _pep(pdp, sink).check(draft, _session())
    assert decision.result == "deny"
    assert len(sink.calls) == 1
    event_type, payload, session = sink.calls[0]
    assert event_type == "pep_denied"
    assert payload["actor"] == "intermediary"
    assert payload["action"] == "w"
    assert payload["resource"] == "self"
    assert payload["event_type"] == "0001"
    assert payload["event_uuid_v7"] == draft.uuid_v7
    assert payload["reason_code"] == "cross-capability-boundary"
    assert session.session_id == "sess-1"


def test_approval_required_emits_audit_immediately() -> None:
    """架构 7.2：判出待批当刻落事件，等待期崩溃也不丢待批请求。"""
    pdp = StubPDP(
        Decision(
            result="approval_required",
            reason_code="core-doc-write",
            decision_source="rule",
        )
    )
    sink = RecordingSink()
    decision = _pep(pdp, sink).check(_draft(), _session())
    assert decision.result == "approval_required"
    assert sink.calls[0][0] == "approval_required"  # 同上
    assert sink.calls[0][1]["reason_code"] == "core-doc-write"
    assert sink.calls[0][1]["action"] == "w"
    assert sink.calls[0][1]["resource"] == "self"
    assert sink.calls[0][1]["event_type"] == "0001"


def test_writer_mismatch_denies_without_pdp() -> None:
    """writer 绑定（H3）：event 与会话 writer 不符即拒，PDP 不参与。"""
    pdp = StubPDP(Decision(result="allow", decision_source="rule"))
    sink = RecordingSink()
    decision = _pep(pdp, sink).check(
        _draft(writer_id="worker-a"), _session(writer_id="intermediary")
    )
    assert decision.result == "deny"
    assert decision.reason_code == "writer-mismatch"
    assert pdp.calls == []  # PDP 未被咨询：绑定检查先行
    assert sink.calls[0][0] == "pep_denied"  # pep.audit 出口规范化为规范名（wire 落盘=编号串）
    assert sink.calls[0][1]["event_writer_id"] == "worker-a"
    assert sink.calls[0][1]["reason_code"] == "writer-mismatch"


def test_audit_rejects_non_whitelist_event_type() -> None:
    sink = RecordingSink()
    pep = _pep(StubPDP(Decision(result="allow", decision_source="rule")), sink)
    with pytest.raises(ValueError, match=r"白名单外事件"):
        pep.audit("0001", {}, _session())


def test_audit_without_bound_sink_fails_closed() -> None:
    pep = _pep(StubPDP(Decision(result="allow", decision_source="rule")))
    with pytest.raises(RuntimeError, match=r"审计出口未绑定"):
        pep.audit("3001", {}, _session())


def test_deny_without_bound_sink_fails_closed() -> None:
    """零审计拒绝路径不允许存在（架构 v5.2 H3）：出口未绑定 → RuntimeError。"""
    pdp = StubPDP(Decision(result="deny", decision_source="rule"))
    with pytest.raises(RuntimeError, match=r"审计出口未绑定"):
        _pep(pdp).check(_draft(), _session())


def test_unregistered_session_writer_is_wiring_error() -> None:
    """会话 writer 未注册＝装配错误（KeyError），不是策略拒绝。"""
    pdp = StubPDP(Decision(result="allow", decision_source="rule"))
    with pytest.raises(KeyError, match=r"未注册的 writer"):
        _pep(pdp).check(_draft(), _session(writer_id="ghost"))


@pytest.mark.parametrize(
    ("event_type", "action", "resource"),
    [
        ("0001", "w", "self"),  # 默认判定：写自己的账
        ("0002", "w", "self"),
        ("1001", "c", "self"),  # 字母 c：压缩触发
        ("4003", "w", "unit"),  # 治理单元域
        ("4008", "x", "tools:mcp"),  # 工具面域
        ("4010", "w", "task"),  # 委派生命周期账本域
        ("4016", "s", "view"),  # 字母 s：中介经 view 段持 s（评审 §2）
        ("4018", "o", "task"),  # 字母 o：仅用户持有；中介申请走批准链
    ],
)
def test_event_judgement_mapping(
    event_type: str, action: str, resource: str
) -> None:
    """判定映射（评审 §7：PDP 判定入参按域表映射）：动作=字母、资源=域。"""
    pdp = StubPDP(Decision(result="allow", decision_source="rule"))
    _pep(pdp, RecordingSink()).check(_draft(event_type=event_type), _session())
    assert pdp.calls == [("intermediary", action, resource)]
