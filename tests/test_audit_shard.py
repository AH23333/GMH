"""LF-02 证人（loomy-found 一卷）：审计事件落独立审计分片。

构想第四章"审计事件不可被用户覆盖或删除"——结构性隔离：审计事件全部落
专属 `events/_audit.jsonl`（writer_id = AUDIT_WRITER_ID），被治理者
（会话 writer）分片永远不含针对自己的审计记录；checked 路径拒收审计
writer（双保险 fail-closed）。

顺带（卷宗 LF-02 附带项）：append() 路由臂收完整审计 draft 时不再静默
丢弃 intent/decision/uuid——writer 强制 _audit，其余透传。
"""

from pathlib import Path

import pytest
import uuid_utils

from harness.bootstrap import bootstrap, init_repo, new_session
from harness.protocol.decision import AUDIT_WRITER_ID
from harness.protocol.event import EventDraft

AUDIT_SHARD = "events/_audit.jsonl"


def _init(tmp_path: Path) -> Path:
    repo = init_repo(tmp_path / "repo")
    return repo


class TestAuditShard:
    def test_audit_events_in_dedicated_shard(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        app.ews.append_event_audit(
            "commit_rejected", {"reason": "测试"}, session
        )
        assert (repo / AUDIT_SHARD).exists()
        audit_events = list(app.event_store.read_shard(AUDIT_WRITER_ID))
        assert [e.event_type for e in audit_events] == ["commit_rejected"]
        assert audit_events[0].writer_id == AUDIT_WRITER_ID
        # 会话分片零审计事件
        assert not list(app.event_store.read_shard(session.writer_id))

    def test_audit_chain_independent(self, tmp_path: Path) -> None:
        """审计分片独立链：seq 0,1 严格 +1（与 会话分片链互不影响）。"""
        repo = _init(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        app.ews.append_event_checked(
            EventDraft(
                event_type="unit_opened",
                writer_id=session.writer_id,
                uuid_v7=str(uuid_utils.uuid7()),
                intent="q",
                decision="allow",
            ),
            session,
        )
        app.ews.append_event_audit("commit_rejected", {"reason": "一"}, session)
        app.ews.append_event_audit("commit_rejected", {"reason": "二"}, session)
        audit = list(app.event_store.read_shard(AUDIT_WRITER_ID))
        assert [e.seq for e in audit] == [0, 1]
        session_events = list(app.event_store.read_shard(session.writer_id))
        assert [e.seq for e in session_events] == [0]

    def test_checked_rejects_audit_writer(self, tmp_path: Path) -> None:
        """双保险：checked 路径拒收审计 writer（结构性隔离，fail-closed）。"""
        repo = _init(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        draft = EventDraft(
            event_type="unit_opened",
            writer_id=AUDIT_WRITER_ID,
            uuid_v7=str(uuid_utils.uuid7()),
            intent="伪装审计 writer",
            decision="allow",
        )
        with pytest.raises(ValueError, match="只能经 audit 路径写入"):
            app.ews.append_event_checked(draft, session)

    def test_append_route_transfers_audit_draft_fields(self, tmp_path: Path) -> None:
        """append() 路由臂：完整审计 draft 透传 intent/decision/uuid（不静默丢）。"""
        repo = _init(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        event_uuid = str(uuid_utils.uuid7())
        receipt = app.ews.append(
            EventDraft(
                event_type="commit_rejected",
                writer_id=session.writer_id,  # 调用方署名被强制改写为 _audit
                uuid_v7=event_uuid,
                intent="cli-commit",
                decision="record",
                payload={"reason": "路由透传"},
            ),
            session,
        )
        assert receipt.affected_event_ids == [event_uuid]
        audit = list(app.event_store.read_shard(AUDIT_WRITER_ID))
        assert len(audit) == 1
        assert audit[0].uuid_v7 == event_uuid
        assert audit[0].intent == "cli-commit"
        assert audit[0].writer_id == AUDIT_WRITER_ID

    def test_replay_includes_audit_shard(self, tmp_path: Path) -> None:
        """重放全序含审计分片（治理观察面完整性）。"""
        repo = _init(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        app.ews.append_event_audit("commit_rejected", {"reason": "重放"}, session)
        result = app.replay.replay()
        assert [e.event_type for e in result.events] == ["commit_rejected"]
        assert result.events[0].writer_id == AUDIT_WRITER_ID

    def test_pep_denied_lands_in_actor_shard(self, tmp_path: Path) -> None:
        """A7：PEP 拒绝审计（3001 pep_denied）=actor 自落（评审矩阵 ●普通）；
        _audit 收窄到治理/审计词（3004-3013）。"""
        repo = _init(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        # writer-mismatch：draft 署非会话 writer → PEP 拒
        draft = EventDraft(
            event_type="unit_opened",
            writer_id="someone-else",
            uuid_v7=str(uuid_utils.uuid7()),
            intent="越权",
            decision="allow",
        )
        with pytest.raises(Exception, match="deny"):
            app.ews.append_event_checked(draft, session)
        actor = list(app.event_store.read_shard(session.writer_id))
        assert [e.event_type for e in actor] == ["pep_denied"]
        assert not list(app.event_store.read_shard(AUDIT_WRITER_ID))
