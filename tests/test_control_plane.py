"""控制面 D5 代落助手与装配证人（批次 F4）。

射程：
- App 装配三字段（index/projector/approvals，F2/F3/B3 复用）；
- D5 助手分片路由：override/anchor/config → orchestrator 分片；inject → main
  checked 路径；治理六词 → _audit 分片（make_orchestrator 代落）；
- D8 只读重放校验：make_orchestrator 脏流即抛（物理篡改首行 → chain_break
  → fail-closed 不代落）；
- unfreeze_writer：快照自 3009 账上回填（不凭记忆）；fail-closed（无 3009 /
  已解冻再解冻 / 空用户侧批准引用）；
- config_set 升号告警联动 F3 SignalProjector（同型 ≥2 → misc-promotion-alert）。
"""

import json
from pathlib import Path

import pytest

from harness.bootstrap import (
    App,
    bootstrap,
    config_set,
    init_repo,
    make_orchestrator,
    mark_anchor,
    new_session,
    override_decision,
    unfreeze_writer,
    user_inject,
)
from harness.governance.approval_store import ReplayApprovalStore
from harness.product.signal_projector import SignalProjector
from harness.protocol.decision import AUDIT_WRITER_ID, SYSTEM_WRITER_ID
from harness.versioning.retrospect_index import RetrospectIndex


def _repo(tmp_path: Path) -> Path:
    return init_repo(tmp_path / "repo")


def _shard_types(app: App, writer_id: str) -> list[str]:
    return [event.event_type for event in app.event_store.read_shard(writer_id)]


class TestAppWiring:
    def test_app_wires_index_projector_approvals(self, tmp_path: Path) -> None:
        app = bootstrap(_repo(tmp_path))
        assert isinstance(app.index, RetrospectIndex)
        assert isinstance(app.projector, SignalProjector)
        assert isinstance(app.approvals, ReplayApprovalStore)


class TestD5Helpers:
    def test_override_decision_orchestrator_shard(self, tmp_path: Path) -> None:
        app = bootstrap(_repo(tmp_path))
        session = new_session(app)
        uuid = override_decision(app, session, "decision-1")
        events = list(app.event_store.read_shard(SYSTEM_WRITER_ID))
        assert _shard_types(app, SYSTEM_WRITER_ID) == ["2005"]
        assert events[0].payload["decision_ref"] == "decision-1"
        assert events[0].payload["decision_source"] == "human"
        assert events[0].uuid_v7 == uuid

    def test_override_decision_requires_ref(self, tmp_path: Path) -> None:
        app = bootstrap(_repo(tmp_path))
        session = new_session(app)
        with pytest.raises(ValueError, match="判定引用"):
            override_decision(app, session, "")

    def test_user_inject_checked_main_shard(self, tmp_path: Path) -> None:
        app = bootstrap(_repo(tmp_path))
        session = new_session(app)
        uuid = user_inject(app, session, "worker-1", "do the thing")
        events = list(app.event_store.read_shard(session.writer_id))
        assert [e.event_type for e in events] == ["4018"]
        assert events[0].intent == "user-inject"
        assert events[0].payload["target"] == "worker-1"
        assert events[0].payload["instruction"] == "do the thing"
        assert events[0].uuid_v7 == uuid

    def test_user_inject_requires_target_and_instruction(self, tmp_path: Path) -> None:
        app = bootstrap(_repo(tmp_path))
        session = new_session(app)
        with pytest.raises(ValueError, match="目标 writer"):
            user_inject(app, session, "", "x")
        with pytest.raises(ValueError, match="指令"):
            user_inject(app, session, "w", "")

    def test_mark_anchor_orchestrator_shard(self, tmp_path: Path) -> None:
        app = bootstrap(_repo(tmp_path))
        session = new_session(app)
        mark_anchor(app, session, "milestone-1")
        events = list(app.event_store.read_shard(SYSTEM_WRITER_ID))
        assert [e.event_type for e in events] == ["4019"]
        assert events[0].payload["note"] == "milestone-1"

    def test_config_set_promotion_alert_f3(self, tmp_path: Path) -> None:
        app = bootstrap(_repo(tmp_path))
        session = new_session(app)
        config_set(app, session, "threshold", "0.8")
        config_set(app, session, "threshold", "0.9")
        alert = next(
            sig
            for sig in app.projector.signals()
            if sig.signal_id == "misc-promotion-alert"
        )
        assert alert.value == {"config-set": 2}
        assert alert.verdict_basis is True


class TestGovernanceSixWords:
    def test_six_words_land_audit_shard(self, tmp_path: Path) -> None:
        app = bootstrap(_repo(tmp_path))
        session = new_session(app)
        orchestrator = make_orchestrator(app, session)
        orchestrator.grant("worker-1", ["file:src/"], "appr-1")
        orchestrator.promote("worker-1", "appr-1")
        orchestrator.demote("worker-1", "appr-1")
        orchestrator.revoke("worker-1", {"4011": "done"})
        orchestrator.freeze("worker-1", {"write": False}, reason="test")
        orchestrator.unfreeze("worker-1", {"write": False}, user_approval_ref="appr-2")
        assert _shard_types(app, AUDIT_WRITER_ID) == [
            "3011",
            "3007",
            "3008",
            "3012",
            "3009",
            "3010",
        ]


class TestD8DirtyStream:
    @staticmethod
    def _tamper_first_line(repo: Path, writer_id: str) -> None:
        shard = repo / "events" / f"{writer_id}.jsonl"
        lines = shard.read_text(encoding="utf-8").splitlines()
        row = json.loads(lines[0])
        row["payload"]["instruction"] = "tampered"
        lines[0] = json.dumps(row, ensure_ascii=False)
        shard.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def test_dirty_stream_fails_closed_before_grant(self, tmp_path: Path) -> None:
        repo = _repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        user_inject(app, session, "w", "first")
        user_inject(app, session, "w", "second")
        self._tamper_first_line(repo, session.writer_id)
        with pytest.raises(ValueError, match="D8"):
            make_orchestrator(app, session).grant("worker-1", ["file:src/"], "appr-1")

    def test_clean_stream_allows_grant(self, tmp_path: Path) -> None:
        app = bootstrap(_repo(tmp_path))
        session = new_session(app)
        uuid = make_orchestrator(app, session).grant("worker-1", ["file:src/"], "appr-1")
        assert uuid
        assert _shard_types(app, AUDIT_WRITER_ID) == ["3011"]


class TestUnfreezeWriter:
    def test_snapshot_backfilled_from_ledger(self, tmp_path: Path) -> None:
        app = bootstrap(_repo(tmp_path))
        session = new_session(app)
        make_orchestrator(app, session).freeze("worker-1", {"write": False}, reason="test")
        unfreeze_writer(app, session, "worker-1", "appr-2")
        events = list(app.event_store.read_shard(AUDIT_WRITER_ID))
        assert [e.event_type for e in events] == ["3009", "3010"]
        assert events[1].payload["snapshot"] == {"write": False}
        assert events[1].payload["approval_ref"] == "appr-2"
        assert events[1].payload["decision_source"] == "human"

    def test_no_freeze_fails_closed(self, tmp_path: Path) -> None:
        app = bootstrap(_repo(tmp_path))
        session = new_session(app)
        with pytest.raises(ValueError, match="fail-closed"):
            unfreeze_writer(app, session, "worker-1", "appr-1")

    def test_double_unfreeze_fails_closed(self, tmp_path: Path) -> None:
        app = bootstrap(_repo(tmp_path))
        session = new_session(app)
        make_orchestrator(app, session).freeze("worker-1", {"write": False}, reason="test")
        unfreeze_writer(app, session, "worker-1", "appr-2")
        with pytest.raises(ValueError, match="fail-closed"):
            unfreeze_writer(app, session, "worker-1", "appr-3")

    def test_empty_user_approval_ref_rejected(self, tmp_path: Path) -> None:
        app = bootstrap(_repo(tmp_path))
        session = new_session(app)
        with pytest.raises(ValueError, match="用户侧批准引用"):
            unfreeze_writer(app, session, "worker-1", "")
