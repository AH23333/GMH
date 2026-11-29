"""ViewReferenceLedger 证人（D②）+ 逐级回退链组合（D-3）。

引用真源=已落盘 ViewObject 集合（保守计数：回滚链可能恢复旧视图——
对象库永不 GC，账仅作清理候选信号）；二次压缩回滚目标=上一版视图。
"""

import json
from pathlib import Path

import pytest
import uuid_utils

from harness.context.compactor import Compactor
from harness.context.reference_ledger import (
    NullLedger,
    ViewReferenceLedger,
)
from harness.governance.approval_store import ReplayApprovalStore
from harness.governance.pdp import RuleBasedPDP
from harness.governance.pep import PEP
from harness.protocol.hlc import HLC
from harness.protocol.refs import ApprovalRef, ContentRef
from harness.protocol.view import ViewObject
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
ORCHESTRATOR = "orchestrator"


def _write_json(path: Path, table: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(table, ensure_ascii=False), encoding="utf-8")
    return path


def _ref(hash_head: str) -> ContentRef:
    return ContentRef(hash=hash_head + "0" * (64 - len(hash_head)), kind="text",
                      media_type="text/plain")


def _view(refs: list[ContentRef]) -> ViewObject:
    return ViewObject(refs=refs, tools_hash="0" * 64, model_params={},
                      prompt_hash="1" * 64, assemble_policy_version="v0")


class TestViewReferenceLedger:
    def test_refcount_over_stored_views(self, tmp_path: Path) -> None:
        store = FsViewStore(tmp_path)
        vo1 = _view([_ref("aa"), _ref("bb")])
        vo2 = _view([_ref("aa"), _ref("cc")])
        store.put(vo1)
        store.put(vo2)
        ledger = ViewReferenceLedger(store)
        assert ledger.refcount(_ref("aa").hash) == 2  # 两视图共同引用
        assert ledger.refcount(_ref("bb").hash) == 1  # 仅 vo1
        assert ledger.refcount(_ref("cc").hash) == 1  # 仅 vo2
        assert ledger.refcount("f" * 64) == 0  # 无引用

    def test_record_is_noop(self, tmp_path: Path) -> None:
        ledger = ViewReferenceLedger(FsViewStore(tmp_path))
        ledger.record(_ref("aa").hash, "view-hash")  # 协议保留 no-op
        assert ledger.refcount(_ref("aa").hash) == 0  # 记录走视图落盘本身

    def test_null_ledger_semantics_unchanged(self) -> None:
        null = NullLedger()
        null.record("x", "y")
        assert null.refcount("x") == 0  # 占位不撒谎


class TestRollbackChain:
    """D-3：二次压缩 + 逐级回退链（回滚目标=上一版视图）。"""

    def _stack(self, tmp_path: Path):
        h = _CompactHarness(tmp_path)
        c = h.compactor()
        # 第一轮：原文视图 view1（refs=[A,B] 真实对象）→ 压缩 → view2（refs=[S]）
        ref_a = h.ews.persist_content(b"content-a", "text", h.mediator())
        ref_b = h.ews.persist_content(b"content-b", "text", h.mediator())
        view1 = _view([ref_a, ref_b])
        view1_input = h.ews.persist_view(view1, h.mediator())  # P5：input_hash=store 键
        _, baseline1 = c.probe_questions(
            "scope-1", h.items(), h.mediator(),
            input_hash=view1_input, model="m", prompt_version="pv",
        )
        ref_c = h.ews.persist_content(b"content-c", "text", h.mediator())
        rid, granted = h.seed_approval()
        u1002_1 = c.execute(
            "scope-1", _view([ref_c]), h.mediator(),
            model="m", prompt_version="pv", input_hash=view1_input,
            output_hash="e" * 64,
            approval_ref=ApprovalRef(required_id=rid, granted_id=granted),
            baseline_ref=baseline1,
            scope_first_hlc=HLC(1, 0), scope_last_hlc=HLC(2, 0),
        )
        return h, c, view1, view1_input, u1002_1

    def test_second_round_compresses_previous_summary(self, tmp_path: Path) -> None:
        """二次压缩：被压缩段=先前摘要（scope_ref 指向 1002 视图）。"""
        h, c, _view1, _view1_input, u1002_1 = self._stack(tmp_path)
        _, baseline2 = c.probe_questions(
            u1002_1, h.items(), h.mediator(),
            input_hash="2" * 64, model="m", prompt_version="pv",
        )
        ref_d = h.ews.persist_content(b"content-d", "text", h.mediator())
        rid2, granted2 = h.seed_approval()
        u1002_2 = c.execute(
            u1002_1, _view([ref_d]), h.mediator(),
            model="m", prompt_version="pv", input_hash="2" * 64,
            output_hash="f" * 64,
            approval_ref=ApprovalRef(required_id=rid2, granted_id=granted2),
            baseline_ref=baseline2,
            scope_first_hlc=HLC(1, 0), scope_last_hlc=HLC(2, 0),
        )
        assert u1002_2 != u1002_1
        events = [e for e in h.ews._event_store.read_shard(WRITER)
                  if e.event_type == "1002"]
        assert events[1].payload["scope_ref"] == u1002_1  # 二次压缩的段=先前摘要

    def test_rollback_restores_previous_view(self, tmp_path: Path) -> None:
        """1005 回滚：二次压缩回滚目标=上一版视图（逐级回退链）。"""
        h, c, _view1, view1_input, u1002_1 = self._stack(tmp_path)
        _, baseline2 = c.probe_questions(
            u1002_1, h.items(), h.mediator(),
            input_hash="2" * 64, model="m", prompt_version="pv",
        )
        ref_d = h.ews.persist_content(b"content-d", "text", h.mediator())
        rid2, granted2 = h.seed_approval()
        c.execute(
            u1002_1, _view([ref_d]), h.mediator(),
            model="m", prompt_version="pv", input_hash="2" * 64,
            output_hash="f" * 64,
            approval_ref=ApprovalRef(required_id=rid2, granted_id=granted2),
            baseline_ref=baseline2,
            scope_first_hlc=HLC(1, 0), scope_last_hlc=HLC(2, 0),
        )
        uuid = c.rollback(u1002_1, view1_input, approval_ref=granted2,
                          session=h.orchestrator_session())
        events = [e for e in h.ews._event_store.read_shard(ORCHESTRATOR)
                  if e.event_type == "1005"]
        assert events[0].uuid_v7 == uuid
        assert events[0].payload["related_1002"] == u1002_1
        assert events[0].payload["target_view_input_hash"] == view1_input

    def test_rollback_requires_approval(self, tmp_path: Path) -> None:
        h, c, _view1, view1_input, u1002_1 = self._stack(tmp_path)
        with pytest.raises(ValueError, match="批准链"):
            c.rollback(u1002_1, view1_input, approval_ref="",
                       session=h.orchestrator_session())


class _CompactHarness:
    def __init__(self, tmp_path: Path) -> None:
        self.repo = tmp_path / "repo"
        self.repo.mkdir(exist_ok=True)
        registry = WriterRegistry()
        for w in (WRITER, ORCHESTRATOR):
            registry.register(
                WriterSpec(writer_id=w, shard_path=f"events/{w}.jsonl",
                           permission_domain="main")
            )
        self.event_store = JsonlEventStore(self.repo)
        self.query = QueryService(ReplayService(self.event_store))
        self._approvals: ReplayApprovalStore | None = None

        def grant_lookup(granted_id: str) -> bool:
            """B3 背书：granted_id 存在且状态=granted（一次性消费后失效）。"""
            if self._approvals is None:
                self._approvals = ReplayApprovalStore(self.query)
            return self._approvals.is_grant_live(granted_id)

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
                                for w in (WRITER, ORCHESTRATOR)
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
            clock=LocalHlc(now_ms=lambda: 1_700_000_000_000),
            redactor=RegexRedactor(
                _write_json(tmp_path / "rules" / "secrets.json", {"rules": []})
            ),
        )
        self.ews._pep.bind_audit_sink(self.ews)

    def compactor(self) -> Compactor:
        return Compactor(self.ews, self.query)

    def mediator(self) -> SessionContext:
        return SessionContext(session_id="m", writer_id=WRITER)

    def orchestrator_session(self) -> SessionContext:
        return SessionContext(session_id="o", writer_id=ORCHESTRATOR)

    def items(self) -> list[dict]:
        return [
            {"q": f"问题 {i}", "a": f"答案 {i}", "evidence_ref": "sha256:" + "3" * 64}
            for i in range(5)
        ]

    def seed_approval(self) -> tuple[str, str]:
        r1 = self.ews.append_event_audit(
            "3002",
            {"session_id": "m", "actor": WRITER, "action": "write_event",
             "resource": "压缩", "subject": "compress", "approver": "user",
             "event_uuid_v7": str(uuid_utils.uuid7()), "decision_source": "rule"},
            self.mediator(),
        )
        rid = r1.affected_event_ids[0]
        r2 = self.ews.append_event_audit(
            "3003", {"approval_required_uuid": rid}, self.mediator(),
        )
        return rid, r2.affected_event_ids[0]
