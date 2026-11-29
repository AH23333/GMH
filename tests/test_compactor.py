"""Compactor 证人（D-1/D-2）：五步契约/题库先落盘/批准绑定一次执行/判卷阈值。

全真实组件集成（真 EWS+PEP+PDP+Store+视图落盘）；1005=编排代落（A7 audit 路径）。
"""

import json
from pathlib import Path

import pytest
import uuid_utils

from harness.context.compactor import Compactor, should_compress
from harness.governance.approval_store import ReplayApprovalStore
from harness.governance.pdp import RuleBasedPDP
from harness.governance.pep import PEP
from harness.protocol.hlc import HLC
from harness.protocol.refs import ApprovalRef
from harness.protocol.view import ViewObject
from harness.session import SessionContext
from harness.substrate.clock import LocalHlc
from harness.substrate.content_store import FsContentStore
from harness.substrate.event_store import JsonlEventStore
from harness.substrate.redactor import RegexRedactor
from harness.substrate.view_store import FsViewStore
from harness.substrate.writer_registry import WriterRegistry, WriterSpec
from harness.versioning.event_write_service import EventWriteService

WRITER = "intermediary"
ORCHESTRATOR = "orchestrator"


def _write_json(path: Path, table: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(table, ensure_ascii=False), encoding="utf-8")
    return path


class Harness:
    """真组件装配（mediator 执行压缩、orchestrator 代落回滚）。"""

    def __init__(self, tmp_path: Path) -> None:
        self.repo = tmp_path / "repo"
        self.repo.mkdir(exist_ok=True)
        registry = WriterRegistry()
        for w in (WRITER, ORCHESTRATOR):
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
                                for w in (WRITER, ORCHESTRATOR)
                            ],
                        },
                    )
                ),
                registry,
                grant_lookup=lambda granted_id: granted_id == "granted-1",
            ),
            event_store=JsonlEventStore(self.repo),
            content_store=FsContentStore(self.repo),
            view_store=FsViewStore(self.repo),
            clock=LocalHlc(now_ms=lambda: 1_700_000_000_000),
            redactor=RegexRedactor(
                _write_json(tmp_path / "rules" / "secrets.json", {"rules": []})
            ),
        )
        self._approvals = None
        self.ews._pep.bind_audit_sink(self.ews)
        self.ews._pep._grant_lookup = self._grant_lookup

    def _grant_lookup(self, granted_id: str) -> bool:
        """B3 背书：granted_id 存在且状态=granted（一次性消费后失效）。"""
        if self._approvals is None:
            self._approvals = self.approvals()
        return self._approvals.is_grant_live(granted_id)

    def session(self, writer: str = WRITER) -> SessionContext:
        return SessionContext(session_id="s", writer_id=writer)

    def query(self):
        from harness.versioning.query_service import QueryService
        from harness.versioning.replay_service import ReplayService

        return QueryService(ReplayService(self.ews._event_store))

    def approvals(self) -> ReplayApprovalStore:
        return ReplayApprovalStore(self.query(), ttl_ms=None)

    def compactor(self) -> Compactor:
        return Compactor(self.ews, self.query())

    def new_view(self) -> ViewObject:
        return ViewObject(
            refs=[], tools_hash="0" * 64, model_params={},
            prompt_hash="1" * 64, assemble_policy_version="v0",
        )

    def seed_approval(self) -> tuple[str, str]:
        """真实批准对：3002（audit）→ 3003（audit）→ 返回 (required_id, granted_id)。"""
        r1 = self.ews.append_event_audit(
            "3002",
            {"session_id": "s", "actor": WRITER, "action": "write_event",
             "resource": "压缩", "subject": "scope-1", "approver": "user",
             "event_uuid_v7": str(uuid_utils.uuid7()), "decision_source": "rule"},
            self.session(),
        )
        rid = r1.affected_event_ids[0]
        r2 = self.ews.append_event_audit(
            "3003", {"approval_required_uuid": rid}, self.session(),
        )
        return rid, r2.affected_event_ids[0]

    def gen(self) -> dict:
        return {
            "input_hash": "2" * 64,
            "model": "test-model",
            "prompt_version": "pv-c-1",
            "output_hash": "e" * 64,
        }

    def items(self) -> list[dict]:
        return [
            {"q": f"问题 {i}", "a": f"答案 {i}", "evidence_ref": "sha256:" + "3" * 64}
            for i in range(5)
        ]


def test_should_compress_trigger_line(tmp_path: Path) -> None:
    assert should_compress(700, 1000) is True  # ≥70% 触发线
    assert should_compress(699, 1000) is False
    with pytest.raises(ValueError, match="budget_chars"):
        should_compress(1, 0)


def test_request_emits_1001_user_initiated_skips(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    c = h.compactor()
    uuid = c.request("scope-1", "用量越线", h.session(), budget_tokens=4096)
    events = [e for e in h.ews._event_store.read_shard(WRITER)]
    assert [e.event_type for e in events] == ["1001"]
    assert events[0].payload["scope_ref"] == "scope-1"
    assert events[0].payload["budget_tokens"] == 4096
    assert uuid == events[0].uuid_v7
    assert c.request("scope-1", "用户主动", h.session(),
                     user_initiated=True) is None  # 用户主动线免申请


def test_probe_questions_persists_baseline_first(tmp_path: Path) -> None:
    """B8 基线出生证明：题库先落盘（content 对象在案）→ 1003 生成型事件。"""
    h = Harness(tmp_path)
    c = h.compactor()
    items = h.items()
    uuid, baseline_ref = c.probe_questions(
        "scope-1", items, h.session(),
        input_hash="2" * 64, model="test-model", prompt_version="pv-c-1",
    )
    baseline_bytes = h.ews.read_content(baseline_ref)  # 题库对象在案（先落盘；ref=ContentRef 对象）
    assert json.loads(baseline_bytes) == items
    events = [e for e in h.ews._event_store.read_shard(WRITER)
              if e.event_type == "1003"]
    assert events[0].payload["baseline_ref"] == baseline_ref.hash
    assert events[0].output_hash == baseline_ref.hash  # 双 hash 信封
    assert events[0].output_kind == "text"
    assert uuid == events[0].uuid_v7


def test_probe_rejects_empty_items(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    with pytest.raises(ValueError, match="题组不得为空"):
        h.compactor().probe_questions("scope-1", [], h.session(),
                                      input_hash="2" * 64, model="m",
                                      prompt_version="pv")


def test_execute_requires_probe_landed(tmp_path: Path) -> None:
    """题组先于压缩（B8）：无 1003 → 1002 拒。"""
    h = Harness(tmp_path)
    with pytest.raises(ValueError, match="题组未落盘"):
        h.compactor().execute("scope-1", h.new_view(), h.session(),
                              model="m", prompt_version="pv",
                              input_hash="2" * 64, output_hash="e" * 64,
                              approval_ref="granted-1",
                              scope_first_hlc=HLC(1, 0),
                              scope_last_hlc=HLC(2, 0))


def test_execute_consumes_approval_once(tmp_path: Path) -> None:
    """批准绑定一次执行：1002 checked 携 ref → PEP 一次性消费；复用同 ref → deny。"""
    h = Harness(tmp_path)
    c = h.compactor()
    c.probe_questions("scope-1", h.items(), h.session(),
                      input_hash="2" * 64, model="m", prompt_version="pv")
    rid, granted_id = h.seed_approval()
    uuid = c.execute("scope-1", h.new_view(), h.session(),
                     model="m", prompt_version="pv",
                     input_hash="2" * 64, output_hash="e" * 64,
                     approval_ref=ApprovalRef(required_id=rid, granted_id=granted_id),
                     baseline_ref=None,
                     scope_first_hlc=HLC(1, 0), scope_last_hlc=HLC(2, 0))
    events = [e for e in h.ews._event_store.read_shard(WRITER)
              if e.event_type == "1002"]
    assert events[0].uuid_v7 == uuid
    assert events[0].payload["approval_ref"] == granted_id
    # 复用同 ref → B3 状态机已 consumed → lookup 失效 → deny（一次性消费）
    try:
        c.execute("scope-1", h.new_view(), h.session(),
                  model="m", prompt_version="pv",
                  input_hash="2" * 64, output_hash="f" * 64,
                  approval_ref=ApprovalRef(required_id=rid, granted_id=granted_id),
                  baseline_ref=None,
                  scope_first_hlc=HLC(1, 0), scope_last_hlc=HLC(2, 0))
    except Exception as err:
        assert "invalid-approval-ref" in str(err) or "deny" in str(err).lower()
    else:
        raise AssertionError("批准引用复用必须 deny（一次性消费）")


def test_score_threshold_margin(tmp_path: Path) -> None:
    """判卷=确定性阈值：score ≥ 基线−10pp → 达标；否则不达标。"""
    h = Harness(tmp_path)
    c = h.compactor()
    items = h.items()
    _, baseline_ref = c.probe_questions(
        "scope-1", items, h.session(),
        input_hash="2" * 64, model="m", prompt_version="pv",
    )
    _uuid, passed = c.score("scope-1", baseline_ref.hash, score=0.95,
                           baseline_score=1.0, per_item=[], session=h.session())
    assert passed is True
    _uuid2, passed2 = c.score("scope-1", baseline_ref.hash, score=0.90,
                             baseline_score=1.0, per_item=[], session=h.session())
    assert passed2 is True  # 恰在 −10pp 边界（0.90 ≥ 0.90）
    _uuid3, passed3 = c.score("scope-1", baseline_ref.hash, score=0.89,
                             baseline_score=1.0, per_item=[], session=h.session())
    assert passed3 is False  # 越界 −11pp
    events = [e for e in h.ews._event_store.read_shard(WRITER)
              if e.event_type == "1004"]
    assert len(events) == 3
    assert events[0].payload["baseline_ref"] == baseline_ref.hash


def test_score_rejects_out_of_range(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    with pytest.raises(ValueError, match="score 超界"):
        h.compactor().score("s", "b", score=1.5, baseline_score=1.0,
                            per_item=[], session=h.session())


def test_rollback_lands_orchestrator_shard(tmp_path: Path) -> None:
    """1005=编排●（A7 audit 路径）：落 orchestrator 分片；无批准拒绝。"""
    h = Harness(tmp_path)
    c = h.compactor()
    with pytest.raises(ValueError, match="批准链"):
        c.rollback("1002-uuid", "view-hash", approval_ref="", session=h.session())
    uuid = c.rollback("1002-uuid", "view-hash", approval_ref="granted-1",
                      session=h.session(ORCHESTRATOR))
    events = list(h.ews._event_store.read_shard(ORCHESTRATOR))
    assert [e.event_type for e in events] == ["1005"]
    assert events[0].payload["related_1002"] == "1002-uuid"
    assert events[0].payload["target_view_input_hash"] == "view-hash"
    assert events[0].uuid_v7 == uuid


def test_score_requires_in_range_baseline(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    with pytest.raises(ValueError, match="score 超界"):
        h.compactor().score("s", "b", score=-0.1, baseline_score=1.0,
                            per_item=[], session=h.session())
