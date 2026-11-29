"""SignalProjector 证人（F3）：账本派生信号/provenance 下钻/拉取式幂等。

纪律锚：初设不变量 11（信号有据——账本派生可下钻到事件依据）、
不变量 8（观测必升号——0998 同型 ≥2 告警）、D16（拉取式投递）。
"""

import json
from pathlib import Path

import uuid_utils

from harness.governance.pdp import RuleBasedPDP
from harness.governance.pep import PEP
from harness.product.signal_projector import SignalProjector
from harness.protocol.event import EventDraft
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
from harness.versioning.retrospect_index import RetrospectIndex

WRITER = "intermediary"


def _write_json(path: Path, table: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(table, ensure_ascii=False), encoding="utf-8")
    return path


class Harness:
    """真组件装配 + 可控事件写入（测试构造直选 event_type）。"""

    def __init__(self, tmp_path: Path) -> None:
        self.repo = tmp_path / "repo"
        self.repo.mkdir(exist_ok=True)
        self._tick = iter(range(1_700_000_000_000, 1_700_020_000_000, 1_000))
        registry = WriterRegistry()
        registry.register(WriterSpec(
            writer_id=WRITER, shard_path=f"events/{WRITER}.jsonl",
            permission_domain="main"))
        self.ews = EventWriteService(
            pep=PEP(
                # WRITER 写 0001-0004（→(w, self)）：评审中介 self 段；
                # 0998/3002/3003 审计词经唯一入口自动路由，不经 PEP
                RuleBasedPDP(_write_json(tmp_path / "policies" / "permissions.json", {
                    "default": "deny",
                    "actors": {WRITER: {"self": "rwmxc"}},
                })),
                registry,
            ),
            event_store=JsonlEventStore(self.repo),
            content_store=FsContentStore(self.repo),
            view_store=FsViewStore(self.repo),
            clock=LocalHlc(now_ms=lambda: next(self._tick)),
            redactor=RegexRedactor(
                _write_json(tmp_path / "rules" / "secrets.json", {"rules": []})),
        )
        self.ews._pep.bind_audit_sink(self.ews)
        self.query = QueryService(ReplayService(self.ews._event_store))
        self.index = RetrospectIndex(self.query)
        self.index.rebuild()
        self.projector = SignalProjector(self.query, self.index)

    def session(self) -> SessionContext:
        return SessionContext(session_id="s", writer_id=WRITER)

    def emit(self, event_type: str, **payload) -> None:
        """写入事件（生成型自动补四元 hash；审计词经唯一入口自动路由——测试只需
        声明类型与 payload）。"""
        gen_kwargs: dict = {}
        if event_type in ("0003", "1002", "1003", "4011"):
            gen_kwargs = {
                "output_kind": "text",
                "input_hash": "a" * 64, "model": "test-model",
                "prompt_version": "test-pv", "output_hash": "b" * 64,
            }
        elif event_type == "4008":
            gen_kwargs = {
                "output_kind": "tool_call",
                "input_hash": "a" * 64, "model": "test-model",
                "prompt_version": "test-pv", "output_hash": "b" * 64,
            }
        draft = EventDraft(
            event_type=event_type,
            writer_id=WRITER,
            uuid_v7=str(uuid_utils.uuid7()),
            intent=f"{event_type} test",
            payload=payload or None,
            **gen_kwargs,
        )
        self.ews.append(draft, self.session())


def test_all_signals_verdict_basis_with_provenance(tmp_path: Path) -> None:
    """账本派生信号：verdict_basis=True 且 provenance 句柄非空。"""
    h = Harness(tmp_path)
    h.emit("0001")
    h.emit("0003", usage={"model": "m", "in_tokens": 100, "out_tokens": 50})
    for sig in h.projector.signals():
        assert sig.verdict_basis is True, sig.signal_id
        assert sig.provenance_handle is not None, sig.signal_id


def test_provenance_drills_down_to_events(tmp_path: Path) -> None:
    """下钻：句柄解析回事件集，计数=信号值（禁止无据之数）。"""
    h = Harness(tmp_path)
    h.emit("0001")
    h.emit("0002", input_hash="a" * 64, selected_count=1, budget_chars=8000,
           estimated_chars=100, assemble_policy_version="test-v0")
    h.emit("0003", usage={"model": "m", "in_tokens": 10, "out_tokens": 5})
    sigs = {s.signal_id: s for s in h.projector.signals()}
    sig = sigs["total-events"]
    events = h.index.resolve_provenance(sig.provenance_handle)
    assert sig.value == len(events) == 3


def test_misc_promotion_alert_at_count_2(tmp_path: Path) -> None:
    """0998 同型 ≥2 → 升号告警（不变量 8）。"""
    h = Harness(tmp_path)
    h.emit("0998", orig_type="weird-thing", first_writer=WRITER)
    sigs = {s.signal_id: s for s in h.projector.signals()}
    assert sigs["misc-promotion-alert"].value == {}  # 1 次：不告警
    h.emit("0998", orig_type="weird-thing", first_writer=WRITER)
    sigs = {s.signal_id: s for s in h.projector.signals()}
    assert sigs["misc-promotion-alert"].value == {"weird-thing": 2}


def test_approval_queue_pending(tmp_path: Path) -> None:
    """pending = 3002 − 3003 − 3013 − 2005。"""
    h = Harness(tmp_path)
    h.emit("3002")
    h.emit("3002")
    h.emit("3003")
    sigs = {s.signal_id: s for s in h.projector.signals()}
    q = sigs["approval-queue"].value
    assert q["pending"] == 1
    assert q["granted"] == 1


def test_usage_tokens_aggregation(tmp_path: Path) -> None:
    """0003/0004 usage 聚合【D4】——预算消耗可重放复算。"""
    h = Harness(tmp_path)
    h.emit("0003", usage={"model": "m", "in_tokens": 100, "out_tokens": 40})
    h.emit("0004", usage={"model": "m", "in_tokens": 30, "out_tokens": 0})
    sigs = {s.signal_id: s for s in h.projector.signals()}
    u = sigs["usage-tokens"].value
    assert u == {"in_tokens": 130, "out_tokens": 40, "calls": 2}


def test_pull_semantics_idempotent(tmp_path: Path) -> None:
    """D16 拉取式：两次 signals() 事件流不变则结果一致。"""
    h = Harness(tmp_path)
    h.emit("0001")
    a = h.projector.signals()
    b = h.projector.signals()
    assert [(s.signal_id, s.value) for s in a] == [(s.signal_id, s.value) for s in b]


def test_signals_reflect_new_events(tmp_path: Path) -> None:
    """拉取式实时性：新事件到达后 signals() 反映（无需手动 rebuild）。"""
    h = Harness(tmp_path)
    h.emit("0001")
    n_before = len(h.projector.signals())
    h.emit("0001")
    sigs = {s.signal_id: s for s in h.projector.signals()}
    assert sigs["total-events"].value == 2
    assert len(h.projector.signals()) >= n_before


def test_layer_coverage_l0_to_l5(tmp_path: Path) -> None:
    """L0-L5 每层至少一条账本派生信号（二次 §8.1 已实装子集）。"""
    h = Harness(tmp_path)
    h.emit("0001")
    layers = {s.layer for s in h.projector.signals()}
    assert {"L0", "L1", "L2", "L3", "L4", "L5"} <= layers


def test_empty_ledger_yields_signals_with_zero_values(tmp_path: Path) -> None:
    """空账本：信号存在且值为零值（不抛不省略——空也是事实）。"""
    h = Harness(tmp_path)
    sigs = {s.signal_id: s for s in h.projector.signals()}
    assert sigs["total-events"].value == 0
    assert sigs["misc-captured-count"].value == {}


def test_signals_do_not_produce_events(tmp_path: Path) -> None:
    """只读契约：signals() 不产事件（事件数前后不变）。"""
    h = Harness(tmp_path)
    h.emit("0001")
    before = len(list(h.query.ordered_events()))
    h.projector.signals()
    after = len(list(h.query.ordered_events()))
    assert before == after
