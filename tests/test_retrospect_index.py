"""RetrospectIndex 证人（F2）：因果邻接上下游/provenance 句柄/投影查询。

因果链构造：genesis(无父) → c1(parent=genesis) → c2(parent=c1) → 跨 writer
child(parent=c2.hlc)——不变量 6 单父链 + 跨 writer 因果。
"""

import json
from pathlib import Path

import pytest
import uuid_utils

from harness.governance.pdp import RuleBasedPDP
from harness.governance.pep import PEP
from harness.protocol.event import Event, EventDraft
from harness.protocol.hlc import HLC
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
from harness.versioning.retrospect_index import EventKey, RetrospectIndex

WRITER = "intermediary"
WORKER = "worker-7f3a"


def _write_json(path: Path, table: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(table, ensure_ascii=False), encoding="utf-8")
    return path


class Harness:
    """真组件装配 + 可控因果链写入（draft 显式携 causal_parent_hlc）。"""

    def __init__(self, tmp_path: Path) -> None:
        self.repo = tmp_path / "repo"
        self.repo.mkdir(exist_ok=True)
        self._tick = iter(range(1_700_000_000_000, 1_700_020_000_000, 1_000))
        registry = WriterRegistry()
        for w in (WRITER, WORKER):
            registry.register(
                WriterSpec(writer_id=w, shard_path=f"events/{w}.jsonl",
                           permission_domain="main")
            )
        self.ews = EventWriteService(
            pep=PEP(
                RuleBasedPDP(
                    _write_json(
                        tmp_path / "policies" / "permissions.json",
                        {
                            "default": "deny",
                            "rules": [
                                {"actor": w, "action": "write_event",
                                 "resource": "*", "result": "allow"}
                                for w in (WRITER, WORKER)
                            ],
                        },
                    )
                ),
                registry,
            ),
            event_store=JsonlEventStore(self.repo),
            content_store=FsContentStore(self.repo),
            view_store=FsViewStore(self.repo),
            clock=LocalHlc(now_ms=lambda: next(self._tick)),
            redactor=RegexRedactor(
                _write_json(tmp_path / "rules" / "secrets.json", {"rules": []})
            ),
        )
        self.ews._pep.bind_audit_sink(self.ews)
        self.query = QueryService(ReplayService(self.ews._event_store))
        self._index: RetrospectIndex | None = None

    def session(self, writer: str) -> SessionContext:
        return SessionContext(session_id="s", writer_id=writer)

    def index(self, fresh: bool = False) -> RetrospectIndex:
        if self._index is None or fresh:
            self._index = RetrospectIndex(self.query)
            self._index.rebuild()
        return self._index

    def emit(self, writer: str, intent: str,
             causal_parent_hlc: HLC | None) -> Event:
        """显式因果链写入（测试构造：绕过自动 HLC 推进——直接指定父）。"""
        draft = EventDraft(
            event_type="0001",
            writer_id=writer,
            uuid_v7=str(uuid_utils.uuid7()),
            intent=intent,
            causal_parent_hlc=causal_parent_hlc,
        )
        receipt = self.ews.append_event_checked(draft, self.session(writer))
        return next(e for e in self.query.ordered_events()
                    if e.uuid_v7 == receipt.affected_event_ids[0])


def test_upstream_walks_ancestors(tmp_path: Path) -> None:
    """上游=祖先链（近→远）：child → parent → genesis。"""
    h = Harness(tmp_path)
    genesis = h.emit(WRITER, "genesis", None)
    c1 = h.emit(WRITER, "c1", genesis.hlc)
    child = h.emit(WRITER, "child", c1.hlc)
    idx = h.index()
    ancestors = idx.upstream(EventKey(child.writer_id, child.seq))
    assert [e.intent for e in ancestors] == ["c1", "genesis"]  # 近→远


def test_upstream_include_self(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    genesis = h.emit(WRITER, "genesis", None)
    c1 = h.emit(WRITER, "c1", genesis.hlc)
    chain = h.index().upstream(EventKey(c1.writer_id, c1.seq), include_self=True)
    assert [e.intent for e in chain] == ["c1", "genesis"]


def test_downstream_bfs(tmp_path: Path) -> None:
    """下游=反向边展开（子节点集合）。"""
    h = Harness(tmp_path)
    genesis = h.emit(WRITER, "genesis", None)
    h.emit(WRITER, "c1", genesis.hlc)
    h.emit(WRITER, "c2", genesis.hlc)  # 分叉：两个子
    descendants = h.index().downstream(EventKey(genesis.writer_id, genesis.seq))
    intents = sorted(e.intent for e in descendants)
    assert intents == ["c1", "c2"]


def test_leaf_has_no_downstream(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    genesis = h.emit(WRITER, "genesis", None)
    leaf = h.emit(WRITER, "leaf", genesis.hlc)
    assert h.index().downstream(EventKey(leaf.writer_id, leaf.seq)) == []


def test_cross_writer_causal_link(tmp_path: Path) -> None:
    """跨 writer 因果边（委派链重放依据 G6）：worker 事件回指中介事件。"""
    h = Harness(tmp_path)
    med_event = h.emit(WRITER, "mediator-decides", None)
    worker_event = h.emit(WORKER, "worker-acts", med_event.hlc)
    idx = h.index()
    assert [e.intent for e in idx.upstream(
        EventKey(worker_event.writer_id, worker_event.seq))] == ["mediator-decides"]
    assert [e.writer_id for e in idx.downstream(
        EventKey(med_event.writer_id, med_event.seq))] == [WORKER]


def test_provenance_register_and_resolve(tmp_path: Path) -> None:
    """句柄 → 事件集（下钻到事件依据——禁止无据之数）。"""
    h = Harness(tmp_path)
    e1 = h.emit(WRITER, "basis-1", None)
    e2 = h.emit(WRITER, "basis-2", e1.hlc)
    idx = h.index()
    idx.register_provenance("sig:L2:lag", [
        EventKey(e1.writer_id, e1.seq), EventKey(e2.writer_id, e2.seq),
    ])
    resolved = idx.resolve_provenance("sig:L2:lag")
    assert [e.intent for e in resolved] == ["basis-1", "basis-2"]


def test_provenance_unknown_handle_rejected(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    with pytest.raises(ValueError, match="未登记"):
        h.index().resolve_provenance("ghost-handle")


def test_provenance_unknown_event_rejected(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    with pytest.raises(ValueError, match="未知事件"):
        h.index().register_provenance("sig:x", [EventKey("ghost", 99)])


def test_by_writer_query(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.emit(WRITER, "m1", None)
    h.emit(WORKER, "w1", None)
    idx = h.index(fresh=True)
    assert [e.intent for e in idx.by_writer(WORKER)] == ["w1"]


def test_by_type_query(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.emit(WRITER, "a", None)
    h.emit(WRITER, "b", None)
    assert len(h.index(fresh=True).by_type("0001")) == 2


def test_by_time_range(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    e1 = h.emit(WRITER, "early", None)
    late = h.emit(WRITER, "late", e1.hlc)
    idx = h.index(fresh=True)
    assert [e.intent for e in idx.by_time_range(0, 1_700_000_000_000)] == ["early"]
    assert [e.intent for e in idx.by_time_range(late.hlc.wall_ms, late.hlc.wall_ms)] == ["late"]


def test_rebuild_picks_up_new_events(tmp_path: Path) -> None:
    """阶段 0 显式 rebuild：新事件到达后刷新（staleness 由调用方管控）。"""
    h = Harness(tmp_path)
    idx = h.index()
    assert len(idx.by_type("0001")) == 0
    h.emit(WRITER, "first", None)
    idx.rebuild()
    assert len(idx.by_type("0001")) == 1
