"""ReplayApprovalStore 证人（B3，R-2）：S1 状态机视图/TTL 读时求值/队列信号/缺口。

事件流即审批状态：3002→required、3003→granted、3013→denied、2005→revoked、
原操作带 ref→consumed、TTL 读时求值→expired（G4 冻结不暂停）；
gaps=granted 无带 ref 原操作（批准后崩溃，D3）。
"""

import json
from pathlib import Path

import uuid_utils

from harness.governance.approval_store import (
    ApprovalRecord,
    ApprovalState,
    ReplayApprovalStore,
)
from harness.governance.pdp import RuleBasedPDP
from harness.governance.pep import PEP
from harness.protocol.refs import ApprovalRef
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

WRITER = "intermediary"
T0 = 1_700_000_000_000


def _write_json(path: Path, table: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(table, ensure_ascii=False), encoding="utf-8")
    return path


class Clock:
    """可调时钟（TTL 读时求值需要推 now）。"""

    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> int:
        return self.now


class Harness:
    def __init__(self, tmp_path: Path) -> None:
        self._clock = Clock()
        self.repo = tmp_path / "repo"
        self.repo.mkdir(exist_ok=True)
        registry = WriterRegistry()
        registry.register(
            WriterSpec(
                writer_id=WRITER,
                shard_path=f"events/{WRITER}.jsonl",
                permission_domain="main",
            )
        )
        self.event_store = JsonlEventStore(self.repo)
        self.query = QueryService(ReplayService(self.event_store))
        granted_ids = lambda: {  # noqa: E731 —— grant_lookup：granted_id 必须是真实 3003
            ev.uuid_v7 for ev in self.query.ordered_events()
            if ev.event_type == "3003"
        }

        def grant_lookup(granted_id: str) -> bool:
            return granted_id in granted_ids()

        self.ews = EventWriteService(
            pep=PEP(
                RuleBasedPDP(
                    _write_json(
                        tmp_path / "policies" / "permissions.json",
                        {
                            "default": "deny",
                            "rules": [
                                {"actor": WRITER, "action": "write_event",
                                 "resource": "*", "result": "allow"}
                            ],
                        },
                    )
                ),
                registry,
                grant_lookup=grant_lookup,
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

    def session(self) -> SessionContext:
        return SessionContext(session_id="sess-1", writer_id=WRITER)

    def store(self, ttl_ms: int | None = None) -> ReplayApprovalStore:
        return ReplayApprovalStore(self.query, ttl_ms=ttl_ms)

    def seed_3002(self) -> str:
        """经 audit 路径落 3002（真实 PEP 出口形态），返回 required_id=3002 uuid。"""
        receipt = self.ews.append_event_audit(
            "3002",
            {
                "session_id": "sess-1",
                "actor": WRITER,
                "action": "write_event",
                "resource": "4003",
                "event_uuid_v7": str(uuid_utils.uuid7()),
                "decision_source": "rule",
            },
            self.session(),
        )
        return receipt.affected_event_ids[0]

    def seed_3003(self, required_id: str) -> str:
        receipt = self.ews.append_event_audit(
            "3003", {"approval_required_uuid": required_id}, self.session(),
        )
        return receipt.affected_event_ids[0]

    def seed_3013(self, required_id: str) -> None:
        self.ews.append_event_audit(
            "3013", {"approval_required_uuid": required_id}, self.session(),
        )

    def seed_2005_revoke(self, required_id: str) -> None:
        self.ews.append_event_audit(
            "2005", {"approval_required_uuid": required_id}, self.session(),
        )

    def seed_consumed_op(self, required_id: str, granted_id: str) -> None:
        """原操作带 approval_ref 落盘（consumed 触发；PDP allow+lookup 放行）。"""
        draft = EventDraftWithRef(required_id, granted_id)
        self.ews.append_event_checked(draft, self.session())


def EventDraftWithRef(required_id: str, granted_id: str):
    from harness.protocol.event import EventDraft

    return EventDraft(
        event_type="4003",
        writer_id=WRITER,
        uuid_v7=str(uuid_utils.uuid7()),
        intent="original op with ref",
        approval_ref=ApprovalRef(required_id=required_id, granted_id=granted_id),
    )


def test_full_lifecycle_to_consumed(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    rid = h.seed_3002()
    store = h.store()
    assert store.status_of(rid, now_ms=T0) == ApprovalState.REQUIRED
    granted_id = h.seed_3003(rid)
    assert store.status_of(rid, now_ms=T0) == ApprovalState.GRANTED
    h.seed_consumed_op(rid, granted_id)
    assert store.status_of(rid, now_ms=T0) == ApprovalState.CONSUMED


def test_denied_via_3013(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    rid = h.seed_3002()
    h.seed_3013(rid)
    assert h.store().status_of(rid, now_ms=T0) == ApprovalState.DENIED


def test_revoked_via_2005(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    rid = h.seed_3002()
    h.seed_3003(rid)
    h.seed_2005_revoke(rid)
    assert h.store().status_of(rid, now_ms=T0) == ApprovalState.REVOKED


def test_ttl_expiry_read_time(tmp_path: Path) -> None:
    """G4：TTL 读时求值——now 越过 created_at+TTL 即 expired（挂起不暂停）。"""
    h = Harness(tmp_path)
    rid = h.seed_3002()
    store = h.store(ttl_ms=1_000)
    assert store.status_of(rid, now_ms=T0 + 500) == ApprovalState.REQUIRED
    assert store.status_of(rid, now_ms=T0 + 1_500) == ApprovalState.EXPIRED
    assert store.status_of(rid, now_ms=T0 + 1_500) == ApprovalState.EXPIRED  # 不暂停：仍 expired


def test_unknown_id_none(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    assert h.store().status_of("01940000-0000-7000-8000-00000000dead", now_ms=T0) is None


def test_queue_signal_counts_and_age(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    first = h.seed_3002()
    h._clock.now = T0 + 500
    second = h.seed_3002()
    store = h.store(ttl_ms=10_000)
    signal = store.queue_signal(now_ms=T0 + 800)
    assert signal["pending"] == 2
    assert signal["oldest_age_ms"] == 800  # 最老=第一条
    assert signal["min_ttl_left_ms"] == 10_000 - 800  # 剩余最小=最老者
    assert [r.required_id for r in store.pending(now_ms=T0 + 800)] == [
        first, second,
    ]  # created_at 升序=最老在前


def test_queue_signal_empty(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    assert h.store().queue_signal(now_ms=T0) == {
        "pending": 0, "oldest_age_ms": 0, "min_ttl_left_ms": None,
    }


def test_gap_detection(tmp_path: Path) -> None:
    """D3：granted 无带 ref 原操作 → 缺口；补原操作 → 缺口闭合。"""
    h = Harness(tmp_path)
    rid = h.seed_3002()
    granted_id = h.seed_3003(rid)
    store = h.store()
    assert store.gaps() == (rid,)
    h.seed_consumed_op(rid, granted_id)
    assert store.gaps() == ()


def test_3013_after_grant_ignored(tmp_path: Path) -> None:
    """状态机单序：granted 后的 3013 不回改状态（迁移只作用于 required）。"""
    h = Harness(tmp_path)
    rid = h.seed_3002()
    h.seed_3003(rid)
    h.seed_3013(rid)
    assert h.store().status_of(rid, now_ms=T0) == ApprovalState.GRANTED


def test_record_shape_matches_protocol(tmp_path: Path) -> None:
    """ApprovalRecord 五字段（required_id/session_id/actor/resource/created_at_ms）。"""
    h = Harness(tmp_path)
    rid = h.seed_3002()
    pending = h.store().pending(now_ms=T0)
    assert len(pending) == 1
    rec = pending[0]
    assert isinstance(rec, ApprovalRecord)
    assert rec.required_id == rid
    assert rec.session_id == "sess-1"
    assert rec.actor == WRITER
    assert rec.resource == "4003"
    assert rec.created_at_ms == T0
