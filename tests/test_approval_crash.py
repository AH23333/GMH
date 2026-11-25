"""审批流证人（架构 8.3 状态机；D3 批准后崩溃中间态）。

全真实组件集成（真 PEP+PDP+EWS+Store），覆盖审批三段轨迹：
- approval_required：PEP 当刻落 3002（payload 记原 draft uuid）+ PolicyRejected；
- grant_approval：批准落 3003 返回 ApprovalRef；否决落 3001
  （reason_code="approval-rejected"）；
- 带 ApprovalRef 重提交原操作（同 uuid）→ PEP grant_lookup 放行
  （decision_source="human"）；
- D3 缺口：grant 后未重提交 → detect_approval_gaps 检出
  （有 approval_granted 无带 ref 原操作，交人工裁决）；
- fail-closed：伪造 required_uuid / 伪造 ref / ref 复用（一次性消费）/
  lookup 未装配 → 全部 deny 路径，零放行。
"""

import json
from pathlib import Path

from harness.bootstrap import (
    ApprovalGap,
    bootstrap,
    detect_approval_gaps,
    find_event,
    grant_approval,
    init_repo,
    new_session,
)
from harness.governance.pep import PEP
from harness.main import main
from harness.protocol.refs import ApprovalRef
from harness.versioning.event_write_service import PolicyRejected


def make_approval_repo(tmp_path: Path) -> Path:
    """main 写 record 需审批、其余全 deny 的仓库（approval_required 判定源）。"""
    repo = init_repo(tmp_path / "repo")
    policy = repo / "policies" / "permissions.json"
    policy.write_text(
        json.dumps(
            {
                "default": "deny",
                "rules": [
                    {
                        "actor": "main",
                        "action": "write_event",
                        "resource": "route_decision",
                        "result": "approval_required",
                        "reason_code": "slider-manual-required",
                    }
                ],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    return repo


def _draft(uuid_v7: str, approval_ref: ApprovalRef | None = None):
    from harness.protocol.event import EventDraft

    return EventDraft(
        event_type="route_decision",
        writer_id="main",
        uuid_v7=uuid_v7,
        intent="approval-test",
        decision="allow",
        approval_ref=approval_ref,
    )


def request_approval(app, session, uuid_v7: str):
    """提交原操作 → PolicyRejected + 3002 落盘；返回 3002 事件。"""
    try:
        app.ews.append_event_checked(_draft(uuid_v7), session)
    except PolicyRejected:
        pass  # approval_required 即拒绝（等待批准）
    else:
        raise AssertionError("approval_required 策略下原操作必须 PolicyRejected")
    events = list(app.event_store.read_shard("main"))
    required = [e for e in events if e.event_type == "approval_required"]
    assert len(required) == 1
    return required[0]


class TestApprovalArc:
    def test_required_emits_3002_with_original_uuid(self, tmp_path: Path) -> None:
        """3002 当刻落盘（架构 7.2）：payload 记原 draft uuid + 挂起上下文。"""
        repo = make_approval_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        original_uuid = "01936b0a-7c00-7000-8000-00000000a001"
        required = request_approval(app, session, original_uuid)
        assert required.payload["event_uuid_v7"] == original_uuid
        assert required.payload["actor"] == "main"
        assert required.payload["resource"] == "route_decision"
        assert required.payload["reason_code"] == "slider-manual-required"

    def test_grant_then_resubmit_full_arc(self, tmp_path: Path) -> None:
        """完整审批弧：3002 → grant 3003 → 带 ref 原操作 checked 放行。"""
        repo = make_approval_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        original_uuid = "01936b0a-7c00-7000-8000-00000000a002"
        required = request_approval(app, session, original_uuid)
        ref = grant_approval(app, session, required.uuid_v7)
        assert ref is not None
        assert ref.required_id == required.uuid_v7
        granted = find_event(app, ref.granted_id)
        assert granted is not None
        assert granted.event_type == "approval_granted"
        assert granted.payload["approval_required_uuid"] == required.uuid_v7
        assert granted.payload["event_uuid_v7"] == original_uuid
        # 带 ref 重提交原操作（同 uuid）→ grant_lookup 放行
        receipt = app.ews.append_event_checked(_draft(original_uuid, ref), session)
        assert receipt.affected_event_ids == [original_uuid]
        executed = find_event(app, original_uuid)
        assert executed is not None
        assert executed.approval_ref == ref
        assert detect_approval_gaps(app) == ()

    def test_reject_branch(self, tmp_path: Path) -> None:
        """否决臂：grant_approval(approved=False) → 3001 approval-rejected。"""
        repo = make_approval_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        required = request_approval(app, session, "01936b0a-7c00-7000-8000-00000000a003")
        assert grant_approval(app, session, required.uuid_v7, approved=False) is None
        denied = [
            e
            for e in app.event_store.read_shard("main")
            if e.event_type == "pep_denied"
        ]
        assert len(denied) == 1
        assert denied[0].payload["reason_code"] == "approval-rejected"
        assert denied[0].payload["decision_source"] == "human"
        assert denied[0].payload["approval_required_uuid"] == required.uuid_v7

    def test_grant_forged_required_uuid_fails_closed(self, tmp_path: Path) -> None:
        """伪造 required_uuid → ValueError，且零事件落盘（fail-closed）。"""
        repo = make_approval_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        try:
            grant_approval(app, session, "01936b0a-7c00-7000-8000-00000000dead")
        except ValueError:
            pass
        else:
            raise AssertionError("伪造 required_uuid 必须 ValueError")
        assert list(app.event_store.read_shard("main")) == []

    def test_grant_non_approval_event_uuid_rejected(self, tmp_path: Path) -> None:
        """required_uuid 指向存在但非 3002 的事件 → ValueError。"""
        repo = make_approval_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        original_uuid = "01936b0a-7c00-7000-8000-00000000a004"
        request_approval(app, session, original_uuid)
        # 非 3002 事件（pep_denied 探针）的 uuid 拿去 grant 必须 fail-closed
        app.ews.append_event_audit("pep_denied", {"probe": "non-3002"}, session)
        denied_uuid = next(
            e.uuid_v7
            for e in app.event_store.read_shard("main")
            if e.event_type == "pep_denied"
        )
        try:
            grant_approval(app, session, denied_uuid)
        except ValueError:
            pass
        else:
            raise AssertionError("非 3002 事件的 uuid 必须 ValueError")


class TestD3CrashGap:
    def test_granted_without_followup_detected(self, tmp_path: Path) -> None:
        """D3（架构 7.2 批准后崩溃中间态）：grant 后崩溃 → 缺口检出。"""
        repo = make_approval_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        required = request_approval(app, session, "01936b0a-7c00-7000-8000-00000000b001")
        ref = grant_approval(app, session, required.uuid_v7)
        assert ref is not None
        gaps = detect_approval_gaps(app)
        assert len(gaps) == 1
        gap = gaps[0]
        assert isinstance(gap, ApprovalGap)
        assert gap.granted_id == ref.granted_id
        assert gap.required_id == required.uuid_v7
        assert gap.actor == "main"

    def test_gap_resolved_after_resubmit(self, tmp_path: Path) -> None:
        """人工裁决后重提交原操作 → 缺口归零（恢复路径闭环）。"""
        repo = make_approval_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        original_uuid = "01936b0a-7c00-7000-8000-00000000b002"
        required = request_approval(app, session, original_uuid)
        ref = grant_approval(app, session, required.uuid_v7)
        assert ref is not None
        assert len(detect_approval_gaps(app)) == 1
        app.ews.append_event_checked(_draft(original_uuid, ref), session)
        assert detect_approval_gaps(app) == ()


class TestRefHardening:
    def test_forged_ref_denied(self, tmp_path: Path) -> None:
        """伪造 granted_id → deny（invalid-approval-ref）+ 3001 留痕。"""
        repo = make_approval_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        forged = ApprovalRef(
            required_id="01936b0a-7c00-7000-8000-00000000dead",
            granted_id="01936b0a-7c00-7000-8000-00000000beef",
        )
        try:
            app.ews.append_event_checked(
                _draft("01936b0a-7c00-7000-8000-00000000c001", forged), session
            )
        except PolicyRejected:
            pass
        else:
            raise AssertionError("伪造 approval_ref 必须 PolicyRejected")
        denied = [
            e
            for e in app.event_store.read_shard("main")
            if e.event_type == "pep_denied"
        ]
        assert len(denied) == 1
        assert denied[0].payload["reason_code"] == "invalid-approval-ref"

    def test_ref_one_time_consumption(self, tmp_path: Path) -> None:
        """一次性消费：原操作落盘后复用同 ref 的第二个事件 → deny。"""
        repo = make_approval_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        original_uuid = "01936b0a-7c00-7000-8000-00000000d001"
        required = request_approval(app, session, original_uuid)
        ref = grant_approval(app, session, required.uuid_v7)
        assert ref is not None
        app.ews.append_event_checked(_draft(original_uuid, ref), session)
        try:
            app.ews.append_event_checked(
                _draft("01936b0a-7c00-7000-8000-00000000d002", ref), session
            )
        except PolicyRejected:
            pass
        else:
            raise AssertionError("已消费的 approval_ref 复用必须 PolicyRejected")

    def test_lookup_not_wired_fails_closed(self, tmp_path: Path) -> None:
        """grant_lookup 未装配（老构造形态）→ 带 ref 事件一律 deny。"""
        repo = make_approval_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        pep_unwired = PEP(app.pdp, app.registry)
        pep_unwired.bind_audit_sink(app.ews)
        ref = ApprovalRef(
            required_id="01936b0a-7c00-7000-8000-00000000e001",
            granted_id="01936b0a-7c00-7000-8000-00000000e002",
        )
        decision = pep_unwired.check(_draft("01936b0a-7c00-7000-8000-00000000e003", ref), session)
        assert decision.result == "deny"
        assert decision.reason_code == "invalid-approval-ref"


class TestApprovalStoreProtocol:
    def test_null_store_semantics(self) -> None:
        """NullApprovalStore：save 静默、get 恒 None、expire 恒 0（阶段 0 占位）。"""
        from harness.governance.approval_store import ApprovalRecord, NullApprovalStore

        store = NullApprovalStore()
        record = ApprovalRecord(
            required_id="01936b0a-7c00-7000-8000-00000000f001",
            session_id="s",
            actor="main",
            resource="route_decision",
            created_at_ms=1,
        )
        store.save(record)
        assert store.get(record.required_id) is None
        assert store.expire(100) == 0


class TestApproveCli:
    def test_approve_and_status(self, tmp_path: Path) -> None:
        """CLI：approve 落 3003；status 展示 D3 缺口。"""
        repo = make_approval_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        required = request_approval(app, session, "01936b0a-7c00-7000-8000-00000001001")
        assert main(["approve", required.uuid_v7, str(repo)]) == 0
        granted = [
            e
            for e in app.event_store.read_shard("main")
            if e.event_type == "approval_granted"
        ]
        assert len(granted) == 1
        assert main(["status", str(repo)]) == 0

    def test_approve_reject_branch(self, tmp_path: Path) -> None:
        repo = make_approval_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        required = request_approval(app, session, "01936b0a-7c00-7000-8000-00000001002")
        assert main(["approve", "--reject", required.uuid_v7, str(repo)]) == 0
        denied = [
            e
            for e in app.event_store.read_shard("main")
            if e.event_type == "pep_denied"
        ]
        assert len(denied) == 1
        assert denied[0].payload["reason_code"] == "approval-rejected"

    def test_approve_forged_uuid_exit_2(self, tmp_path: Path) -> None:
        repo = make_approval_repo(tmp_path)
        assert main(["approve", "not-a-uuid", str(repo)]) == 2
