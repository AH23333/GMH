"""S9 id_conflict 人工裁决回填闭环证人（批次①三件套之二；二次 §10 L279
"人工裁决队列消费后经审批流回填——回填路径补齐"）。

覆盖：resolve_id_conflict 落 3002+3003 成对（审批流账面完整）、fail-closed
三拒（冲突不在案/选边案外/重复裁决）、replay 消费裁决（chosen 副本回填入流、
findings 照报留痕）、半程裁决不生效（缺 3003）、未裁决全副本退出回归、
重放幂等、ApprovalRef 配对、record_replay_findings 幂等。
"""

import json
from pathlib import Path

import pytest

from harness.bootstrap import (
    bootstrap,
    find_event,
    init_repo,
    new_session,
    record_replay_findings,
    resolve_id_conflict,
)
from harness.protocol.canonical import jcs_sha256_hex
from harness.protocol.event import Event
from harness.protocol.hlc import HLC

_UUID_A = "01936b0a-7c00-7000-8000-0000000000a1"
_UUID_B = "01936b0a-7c00-7000-8000-0000000000b2"


class Chain:
    """测试辅助：按真实链构造事件行（与 test_replay_service 同规则）。"""

    def __init__(self, writer_id: str = "main", wall: int = 1_700_000_000_000) -> None:
        self.writer_id = writer_id
        self.wall = wall
        self.prev_dict: dict | None = None
        self.n = 0

    def prev_hash(self) -> str:
        if self.prev_dict is None:
            return "0" * 64
        return jcs_sha256_hex(self.prev_dict)

    def line(
        self,
        event_type: str = "0001",
        *,
        uuid: str,
        seq: int | None = None,
        wall: int | None = None,
        intent: str = "resolution-test",
    ) -> str:
        event = Event(
            event_type=event_type,
            hlc=HLC(wall if wall is not None else self.wall, self.n),
            seq=self.n if seq is None else seq,
            writer_id=self.writer_id,
            uuid_v7=uuid,
            intent=intent,
            prev_hash=self.prev_hash(),
            payload=None,
        )
        self.prev_dict = event.to_json_dict()
        self.n += 1
        return json.dumps(event.to_json_dict(), ensure_ascii=False)


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    init_repo(root)
    return root


@pytest.fixture()
def app(repo: Path):
    return bootstrap(repo)


@pytest.fixture()
def session(app):
    return new_session(app)


def shard_path(app, writer: str) -> Path:
    return Path(app.event_store._root) / "events" / f"{writer}.jsonl"


def raw_write(app, writer: str, lines: list[str]) -> None:
    """直写分片文件：模拟分片抄送/备份恢复（绕开 writer 绑定）。"""
    shard = shard_path(app, writer)
    shard.parent.mkdir(parents=True, exist_ok=True)
    with shard.open("a", encoding="utf-8", newline="\n") as fh:
        for line in lines:
            fh.write(line + "\n")


def seed_conflict(app) -> None:
    """同 uuid 异内容冲突：main 与 worker-a 各持一副本。"""
    raw_write(app, "main", [Chain("main").line(uuid=_UUID_A, intent="main-copy")])
    raw_write(
        app,
        "worker-a",
        [Chain("worker-a").line(uuid=_UUID_A, intent="worker-copy")],
    )


def audit_payloads(app, event_type: str) -> list[dict]:
    payloads = []
    for writer_id in app.event_store.writer_ids():
        for event in app.event_store.read_shard(writer_id):
            if event.event_type == event_type and isinstance(event.payload, dict):
                payloads.append(event.payload)
    return payloads


class TestResolveIdConflict:
    def test_resolution_roundtrip(self, app, session) -> None:
        """裁决闭环：3005 在案 → 3002+3003 成对落账 → replay 回填 chosen 副本。"""
        seed_conflict(app)
        record_replay_findings(app, session)
        ref = resolve_id_conflict(app, session, _UUID_A, "main", 0)
        assert ref is not None
        # 3002 裁决申请：payload 逐键
        req = audit_payloads(app, "3002")
        assert len(req) == 1
        assert req[0]["kind"] == "id_conflict_resolution"
        assert req[0]["uuid_v7"] == _UUID_A
        assert req[0]["event_uuid_v7"] == _UUID_A
        assert req[0]["chosen_writer_id"] == "main"
        assert req[0]["chosen_seq"] == 0
        assert isinstance(req[0]["copies"], list) and len(req[0]["copies"]) == 2
        # 3003 批准回指该 3002
        granted = audit_payloads(app, "3003")
        assert len(granted) == 1
        assert granted[0]["approval_required_uuid"] == ref.required_id
        assert granted[0]["event_uuid_v7"] == _UUID_A
        # replay：chosen 副本回填入流（审计词照在全序），finding 照报
        result = app.replay.replay()
        conflict_events = [e for e in result.events if e.uuid_v7 == _UUID_A]
        assert len(conflict_events) == 1
        assert conflict_events[0].intent == "main-copy"
        assert len(result.id_conflicts) == 1
        assert result.id_conflicts[0].uuid_v7 == _UUID_A

    def test_no_conflict_in_ledger_rejected(self, app, session) -> None:
        """fail-closed：冲突不在案（账上无 3005）→ ValueError，零落账。"""
        with pytest.raises(ValueError, match="不在案"):
            resolve_id_conflict(app, session, _UUID_B, "main", 0)
        assert audit_payloads(app, "3002") == []

    def test_chosen_not_in_copies_rejected(self, app, session) -> None:
        """fail-closed：选边必须为 3005 payload.copies 案内坐标。"""
        seed_conflict(app)
        record_replay_findings(app, session)
        with pytest.raises(ValueError, match="案内副本集"):
            resolve_id_conflict(app, session, _UUID_A, "worker-z", 9)
        assert audit_payloads(app, "3002") == []

    def test_double_resolution_rejected(self, app, session) -> None:
        """同冲突仅裁一次：二次裁决 ValueError（先裁决不落任何新事件）。"""
        seed_conflict(app)
        record_replay_findings(app, session)
        resolve_id_conflict(app, session, _UUID_A, "main", 0)
        with pytest.raises(ValueError, match="仅裁一次"):
            resolve_id_conflict(app, session, _UUID_A, "worker-a", 0)
        assert len(audit_payloads(app, "3002")) == 1


class TestReplayResolution:
    def test_unresolved_all_copies_exit(self, app, session) -> None:
        """回归：未裁决冲突全副本退出事件流（fail-closed 原状）。"""
        seed_conflict(app)
        result = app.replay.replay()
        assert all(e.uuid_v7 != _UUID_A for e in result.events)
        assert len(result.id_conflicts) == 1

    def test_half_resolution_not_effective(self, app, session) -> None:
        """半程裁决不生效：只落 3002（缺 3003 批准）→ 全副本照旧退出。"""
        seed_conflict(app)
        record_replay_findings(app, session)
        app.ews.append_event_audit(
            "3002",
            {
                "kind": "id_conflict_resolution",
                "event_uuid_v7": _UUID_A,
                "uuid_v7": _UUID_A,
                "chosen_writer_id": "main",
                "chosen_seq": 0,
                "copies": [{"writer_id": "main", "seq": 0}],
                "note": "half-way",
            },
            session,
        )
        result = app.replay.replay()
        assert all(e.uuid_v7 != _UUID_A for e in result.events)
        assert len(result.id_conflicts) == 1

    def test_resolution_picks_worker_copy(self, app, session) -> None:
        """裁决选非首位副本：worker-a 副本（OrderKey 后位）回填入流。"""
        seed_conflict(app)
        record_replay_findings(app, session)
        resolve_id_conflict(app, session, _UUID_A, "worker-a", 0)
        result = app.replay.replay()
        conflict_events = [e for e in result.events if e.uuid_v7 == _UUID_A]
        assert len(conflict_events) == 1
        assert conflict_events[0].intent == "worker-copy"
        assert conflict_events[0].writer_id == "worker-a"

    def test_replay_idempotent_after_resolution(self, app, session) -> None:
        """重放幂等：裁决后两次重放结果逐项一致。"""
        seed_conflict(app)
        record_replay_findings(app, session)
        resolve_id_conflict(app, session, _UUID_A, "main", 0)
        first = app.replay.replay()
        second = app.replay.replay()
        assert [e.uuid_v7 for e in first.events] == [e.uuid_v7 for e in second.events]
        assert first.id_conflicts == second.id_conflicts
        assert first.duplicates == second.duplicates


class TestLedgerPairing:
    def test_approval_ref_pairing(self, app, session) -> None:
        """ApprovalRef 配对：required_id/granted_id 与账上 3002/3003 事件对应。"""
        seed_conflict(app)
        record_replay_findings(app, session)
        ref = resolve_id_conflict(app, session, _UUID_A, "main", 0)
        required = find_event(app, ref.required_id)
        granted = find_event(app, ref.granted_id)
        assert required is not None and required.event_type == "3002"
        assert granted is not None and granted.event_type == "3003"

    def test_record_findings_idempotent_after_resolution(
        self, app, session
    ) -> None:
        """record_replay_findings 幂等：裁决后重跑不重复落 3005（3004/3005 防重）。"""
        seed_conflict(app)
        record_replay_findings(app, session)
        resolve_id_conflict(app, session, _UUID_A, "main", 0)
        record_replay_findings(app, session)
        found = [
            payload
            for payload in audit_payloads(app, "3005")
            if payload.get("uuid_v7") == _UUID_A
        ]
        assert len(found) == 1
