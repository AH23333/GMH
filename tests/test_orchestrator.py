"""GovOrchestrator 证人（B4）：§5.3 触发表代落 + D8 前置 + 调度回调 + B3 组合。

每笔代落：D8 重放校验先行（脏流即抛不代落）→ 审计出口 → W3 路由 `_audit`
（3004-3013 臂，A7）；3009 附调度挂起回调、3010 附恢复回调（只认用户侧）；
3013 组合 ReplayApprovalStore pending 校验（B3）。
"""

import json
from pathlib import Path

import pytest

from harness.governance.approval_store import ReplayApprovalStore
from harness.governance.orchestrator import GovOrchestrator
from harness.governance.pdp import RuleBasedPDP
from harness.governance.pep import PEP
from harness.protocol.decision import AUDIT_WRITER_ID
from harness.session import SessionContext
from harness.substrate.clock import LocalHlc
from harness.substrate.content_store import FsContentStore
from harness.substrate.event_store import JsonlEventStore
from harness.substrate.redactor import RegexRedactor
from harness.substrate.view_store import FsViewStore
from harness.substrate.writer_registry import WriterRegistry, WriterSpec
from harness.versioning.event_write_service import EventWriteService
from harness.versioning.query_service import QueryService
from harness.versioning.replay_service import ReplayService

ORCHESTRATOR = "orchestrator"
T0 = 1_700_000_000_000


def _write_json(path: Path, table: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(table, ensure_ascii=False), encoding="utf-8")
    return path


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> int:
        return self.now


class Harness:
    """真组件装配（编排会话=orchestrator writer；A7 系统观测词落其分片）。"""

    def __init__(self, tmp_path: Path) -> None:
        self._clock = Clock()
        self.repo = tmp_path / "repo"
        self.repo.mkdir(exist_ok=True)
        registry = WriterRegistry()
        registry.register(
            WriterSpec(
                writer_id=ORCHESTRATOR,
                shard_path=f"events/{ORCHESTRATOR}.jsonl",
                permission_domain="system",
            )
        )
        self.event_store = JsonlEventStore(self.repo)
        self.query = QueryService(ReplayService(self.event_store))
        self.ews = EventWriteService(
            pep=PEP(
                RuleBasedPDP(
                    _write_json(
                        tmp_path / "policies" / "permissions.json",
                        {
                            "default": "deny",
                            "rules": [
                                {"actor": ORCHESTRATOR, "action": "write_event",
                                 "resource": "*", "result": "allow"}
                            ],
                        },
                    )
                ),
                registry,
            ),
            event_store=self.event_store,
            content_store=FsContentStore(self.repo),
            view_store=FsViewStore(self.repo),
            clock=LocalHlc(now_ms=lambda: self._clock.now),
            redactor=RegexRedactor(
                _write_json(tmp_path / "rules" / "secrets.json", {"rules": []})
            ),
        )
        self.ews._pep.bind_audit_sink(self.ews)
        self.audit_events: list[tuple[str, dict]] = []

    def session(self) -> SessionContext:
        return SessionContext(session_id="sys-1", writer_id=ORCHESTRATOR)

    def orchestrator(
        self,
        approvals: ReplayApprovalStore | None = None,
        replay_check=None,
        **kw,
    ) -> GovOrchestrator:
        return GovOrchestrator(
            ews=self.ews,
            session=self.session(),
            replay_check=replay_check if replay_check is not None else (lambda: None),
            now_ms=lambda: self._clock.now,
            approvals=approvals,
            **kw,
        )

    def audit_shard(self) -> list:
        return list(self.event_store.read_shard(AUDIT_WRITER_ID))


def test_promote_lands_3007_in_audit_shard(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    uuid = h.orchestrator().promote("worker-a", approval_ref="ap-1")
    audit = h.audit_shard()
    assert [e.event_type for e in audit] == ["3007"]
    assert audit[0].uuid_v7 == uuid
    assert audit[0].payload == {"target": "worker-a", "approval_ref": "ap-1"}
    assert audit[0].writer_id == AUDIT_WRITER_ID  # W3：3004-3013 → _audit（编排代落）


def test_demote_lands_3008(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.orchestrator().demote("worker-a", approval_ref="ap-2")
    assert [e.event_type for e in h.audit_shard()] == ["3008"]


def test_freeze_lands_3009_with_snapshot_and_suspends(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    suspended: list[str] = []
    orch = h.orchestrator(on_freeze=suspended.append)
    snapshot = {"self": "rw", "task": "", "git": ""}
    orch.freeze("worker-a", snapshot, reason="2004 阻断证实")
    audit = h.audit_shard()
    assert [e.event_type for e in audit] == ["3009"]
    assert audit[0].payload["snapshot"] == snapshot  # 保留集置空快照（解冻回填依据）
    assert suspended == ["worker-a"]  # 调度挂起回调


def test_freeze_rejects_empty_snapshot(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    with pytest.raises(ValueError, match="快照不得为空"):
        h.orchestrator().freeze("worker-a", {}, reason="x")
    assert h.audit_shard() == []  # 拒绝即零代落


def test_unfreeze_requires_user_side_and_resumes(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    resumed: list[str] = []
    orch = h.orchestrator(on_unfreeze=resumed.append)
    with pytest.raises(ValueError, match="只认用户侧"):
        orch.unfreeze("worker-a", {"self": "rw"}, user_approval_ref="")
    orch.unfreeze("worker-a", {"self": "rw"}, user_approval_ref="user-ap-9")
    audit = h.audit_shard()
    assert [e.event_type for e in audit] == ["3010"]
    assert audit[0].payload["decision_source"] == "human"
    assert resumed == ["worker-a"]  # 调度恢复（排队 4018 进装配）


def test_grant_scope_recorded_and_validated(tmp_path: Path) -> None:
    h = Harness(tmp_path)

    def reject_bad(scope: list[str]) -> None:
        if any(not p.startswith("/") for p in scope):
            raise ValueError("路径必须绝对")

    orch = h.orchestrator(scope_validator=reject_bad)
    with pytest.raises(ValueError, match="绝对"):
        orch.grant("worker-a", ["relative/path"], approval_ref="ap-3")
    uuid = orch.grant("worker-a", ["/src"], approval_ref="ap-3")
    audit = h.audit_shard()
    assert [e.event_type for e in audit] == ["3011"]
    assert audit[0].payload == {
        "target": "worker-a", "scope": ["/src"], "approval_ref": "ap-3",
        "initiator": ORCHESTRATOR,
    }
    assert audit[0].uuid_v7 == uuid


def test_revoke_requires_terminal_evidence(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    with pytest.raises(ValueError, match="终态证据"):
        h.orchestrator().revoke("worker-a", {})
    h.orchestrator().revoke("worker-a", {"word": "4011", "uuid": "u-1"})
    assert [e.event_type for e in h.audit_shard()] == ["3012"]


def test_deny_approval_pending_check_via_b3(tmp_path: Path) -> None:
    """3013 组合 B3：目标 3002 处于 pending 才代落（非 pending 拒且零落账）。"""
    h = Harness(tmp_path)
    store = ReplayApprovalStore(h.query, ttl_ms=None)
    with pytest.raises(ValueError, match="非 pending"):
        h.orchestrator(approvals=store).deny_approval("01940000-0000-7000-8000-00000000dead")
    # 造 pending：audit 路径落 3002
    h.ews.append_event_audit(
        "3002",
        {"session_id": "s", "actor": "main", "action": "write_event",
         "resource": "4003", "event_uuid_v7": "orig-1", "decision_source": "rule"},
        h.session(),
    )
    rid = h.query.ordered_events()[-1].uuid_v7
    h.orchestrator(approvals=store).deny_approval(rid)
    assert [e.event_type for e in h.audit_shard()] == ["3013"]
    # 已 denied 后再次否决 → 非 pending 拒
    with pytest.raises(ValueError, match="非 pending"):
        h.orchestrator(approvals=store).deny_approval(rid)
    assert len(h.audit_shard()) == 1  # 零重复代落


def test_role_state_guard_blocks_change(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    orch = h.orchestrator(role_state=lambda w: "completed")  # 终态不可变
    with pytest.raises(ValueError, match="不可变"):
        orch.promote("worker-a", approval_ref="ap-4")
    assert h.audit_shard() == []


def test_d8_replay_check_fail_closed(tmp_path: Path) -> None:
    """D8：代落前重放校验——脏流即抛、零代落（fail-closed）。"""
    h = Harness(tmp_path)

    def dirty() -> None:
        raise ValueError("重放 findings 非空（chain_break）")

    orch = h.orchestrator(replay_check=dirty)
    with pytest.raises(ValueError, match="chain_break"):
        orch.promote("worker-a", approval_ref="ap-5")
    assert h.audit_shard() == []  # 脏流零代落


def test_batch_sweep_emits_3012_for_expired_grants(tmp_path: Path) -> None:
    """批次扫描兜底：到期 3011 → 代落 3012（防授予泄漏存活）。"""
    h = Harness(tmp_path)
    expired = [("worker-a", {"word": "3011", "scope": ["/src"]}),
               ("worker-b", {"word": "3011", "scope": ["/docs"]})]
    uuids = h.orchestrator().batch_sweep(expired)
    assert len(uuids) == 2
    audit = h.audit_shard()
    assert [e.event_type for e in audit] == ["3012", "3012"]
    assert {e.payload["target"] for e in audit} == {"worker-a", "worker-b"}


# ---------- C3：2008 循环观测与熔断分支（组合 B2 LoopDetector）----------


def test_record_loop_annotation_then_fuse_freezes(tmp_path: Path) -> None:
    """边16/17：2008 注记级代落；达熔断阈值 → 关联 3009 冻结（处置链）。"""
    from harness.governance.detector_registry import LoopDetector

    h = Harness(tmp_path)
    detector = LoopDetector(window=8, threshold=3)
    orch = h.orchestrator()
    finding = None
    for _ in range(3):
        finding = detector.feed("sig-loop")
    assert finding.count == 3
    with pytest.raises(ValueError, match="置空快照"):
        orch.record_loop("worker-a", finding.signature, finding.count)  # 达阈值未带快照
    uuid = orch.record_loop(
        "worker-a", finding.signature, finding.count,
        fuse_snapshot={"self": "rw", "task": ""},
    )
    loop_events = [e for e in h.event_store.read_shard(ORCHESTRATOR)
                   if e.event_type == "2008"]  # 2008=编排●→orchestrator 分片（A7）
    audit = h.audit_shard()
    assert [e.event_type for e in audit] == ["3009"]  # 处置链：关联冻结落 _audit
    assert loop_events[0].payload["count"] == 3
    assert audit[0].payload["target"] == "worker-a"


def test_record_loop_below_threshold_annotates_only(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.orchestrator().record_loop("worker-a", "sig-x", 1)
    events = [e for e in h.event_store.read_shard(ORCHESTRATOR)
              if e.event_type == "2008"]
    assert len(events) == 1  # 注记级：不冻结（orchestrator 分片）
