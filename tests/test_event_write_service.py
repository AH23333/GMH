"""EventWriteService 证人：唯一入口路由 / 双路径 / 链填充 / 脱敏 / persist_view。

全真实组件集成（真 PEP+PDP+Store+Clock+Redactor），覆盖：
架构 7.2 双入口全臂（allow / deny / approval_required / WL×2）、
writer 绑定、链与 seq 连续性（含审计与 checked 交错）、脱敏落盘、A3。
"""

import itertools
import json
from pathlib import Path

import pytest
import uuid_utils

from harness.governance.pdp import RuleBasedPDP
from harness.governance.pep import PEP
from harness.protocol.canonical import (
    GENESIS_PREV_HASH,
    jcs_sha256_hex,
    loads_strict,
)
from harness.protocol.decision import AUDIT_WRITER_ID
from harness.protocol.event import EventDraft
from harness.protocol.hlc import HLC
from harness.protocol.view import ViewObject
from harness.session import SessionContext
from harness.substrate.clock import LocalHlc
from harness.substrate.content_store import FsContentStore
from harness.substrate.event_store import JsonlEventStore
from harness.substrate.redactor import RegexRedactor
from harness.substrate.view_store import FsViewStore
from harness.substrate.writer_registry import WriterRegistry, WriterSpec
from harness.versioning.event_write_service import (
    EventWriteService,
    PolicyRejected,
)

WRITER = "intermediary"
SECRET = "sk-abcdef1234567890"


def _write_json(path: Path, table: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(table, ensure_ascii=False), encoding="utf-8")
    return path


def _pdp_allowing(tmp_path: Path) -> RuleBasedPDP:
    return RuleBasedPDP(
        _write_json(
            tmp_path / "policies" / "permissions.json",
            {
                "default": "deny",
                "rules": [
                    {"actor": WRITER, "action": "write_event", "resource": "*", "result": "allow"}
                ],
            },
        )
    )


def _pdp_denying(tmp_path: Path) -> RuleBasedPDP:
    return RuleBasedPDP(
        _write_json(
            tmp_path / "policies" / "deny.json",
            {"default": "deny", "rules": []},
        )
    )


def _pdp_requiring_approval(tmp_path: Path) -> RuleBasedPDP:
    return RuleBasedPDP(
        _write_json(
            tmp_path / "policies" / "approval.json",
            {
                "default": "deny",
                "rules": [
                    {
                        "actor": WRITER,
                        "action": "write_event",
                        "resource": "*",
                        "result": "approval_required",
                        "reason_code": "core-doc-write",
                    }
                ],
            },
        )
    )


def _redactor(tmp_path: Path) -> RegexRedactor:
    return RegexRedactor(
        _write_json(
            tmp_path / "rules" / "secrets.json",
            {
                "rules": [
                    {"rule_id": "test-secret", "pattern": "sk-[a-z0-9]{8,}", "whitelist": []}
                ]
            },
        )
    )


class Harness:
    """真实组件全装配（bootstrap 装配序的测试内复刻）。"""

    def __init__(self, tmp_path: Path, pdp: RuleBasedPDP) -> None:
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
        self.clock = LocalHlc(now_ms=lambda: 1_700_000_000_000)
        self.event_store = JsonlEventStore(self.repo)
        self.ews = EventWriteService(
            pep := PEP(pdp, registry),
            self.event_store,
            FsContentStore(self.repo),
            FsViewStore(self.repo),
            self.clock,
            _redactor(tmp_path),
        )
        self.pep = pep
        # 回绑审计出口（PEP→EWS 构造环解法）
        pep.bind_audit_sink(self.ews)

    def session(self) -> SessionContext:
        return SessionContext(session_id="sess-1", writer_id=WRITER)

    def draft(
        self,
        event_type: str = "route_decision",
        intent: str = "plain intent",
        payload: dict | None = None,
    ) -> EventDraft:
        return EventDraft(
            event_type=event_type,
            writer_id=WRITER,
            uuid_v7=str(uuid_utils.uuid7()),
            intent=intent,
            decision="record",
            payload=payload,
        )

    def shard_events(self) -> list:
        return list(self.event_store.read_shard(WRITER))

    def audit_events(self) -> list:
        """治理/审计分片事件（A7：3004-3013 落专属 `_audit`；3001-3003 走 actor 分片）。"""
        return list(self.event_store.read_shard(AUDIT_WRITER_ID))

    def shard_text(self) -> str:
        return (self.repo / "events" / f"{WRITER}.jsonl").read_text(encoding="utf-8")


def test_append_allow_fills_and_persists(tmp_path: Path) -> None:
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    draft = h.draft()
    receipt = h.ews.append(draft, h.session())
    events = h.shard_events()
    assert len(events) == 1
    event = events[0]
    assert event.uuid_v7 == draft.uuid_v7
    assert event.seq == 0
    assert event.prev_hash == GENESIS_PREV_HASH
    assert event.hlc == HLC(1_700_000_000_000, 0)
    assert receipt.affected_event_ids == [draft.uuid_v7]
    assert receipt.decisions[0].result == "allow"


def test_append_chain_links_two_events(tmp_path: Path) -> None:
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    h.ews.append(h.draft(), h.session())
    h.ews.append(h.draft(), h.session())
    first, second = h.shard_events()
    assert second.seq == 1
    assert second.prev_hash == jcs_sha256_hex(first.to_json_dict())


def test_deny_leaves_pep_denied_in_actor_shard(tmp_path: Path) -> None:
    """A7：deny 的 3001 审计=actor 自落（评审矩阵 ●普通），原事件不落盘。"""
    h = Harness(tmp_path, _pdp_denying(tmp_path))
    draft = h.draft()
    with pytest.raises(PolicyRejected) as excinfo:
        h.ews.append(draft, h.session())
    assert excinfo.value.decision.result == "deny"
    events = h.shard_events()
    assert [e.event_type for e in events] == ["pep_denied"]
    assert events[0].seq == 0
    assert events[0].payload["event_uuid_v7"] == draft.uuid_v7
    assert draft.uuid_v7 != events[0].uuid_v7  # 原事件未落盘
    assert h.audit_events() == []  # 治理/审计分片不含 3001（A7 actor 自落）


def test_approval_required_persists_audit_and_raises(tmp_path: Path) -> None:
    h = Harness(tmp_path, _pdp_requiring_approval(tmp_path))
    with pytest.raises(PolicyRejected) as excinfo:
        h.ews.append(h.draft(), h.session())
    assert excinfo.value.decision.result == "approval_required"
    assert [e.event_type for e in h.shard_events()] == ["approval_required"]


def test_writer_mismatch_denied_and_audited(tmp_path: Path) -> None:
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    rogue = EventDraft(
        event_type="route_decision",
        writer_id="worker-a",
        uuid_v7=str(uuid_utils.uuid7()),
        intent="rogue",
        decision="record",
    )
    with pytest.raises(PolicyRejected) as excinfo:
        h.ews.append(rogue, h.session())
    assert excinfo.value.decision.reason_code == "writer-mismatch"
    denied = h.shard_events()[0]
    assert denied.event_type == "pep_denied"
    assert denied.payload["event_writer_id"] == "worker-a"


def test_audit_type_routed_to_audit_path_skipping_pep(tmp_path: Path) -> None:
    """审计类型经 append() 走 audit 路径：PEP 不参与（不 deny）。"""
    h = Harness(tmp_path, _pdp_denying(tmp_path))
    receipt = h.ews.append_event_audit("pep_denied", {"k": "v"}, h.session())
    assert len(receipt.affected_event_ids) == 1
    assert receipt.decisions == []  # 跳过 PEP：无判定入回执
    audit = h.shard_events()
    assert [e.event_type for e in audit] == ["pep_denied"]
    assert audit[0].payload == {"k": "v"}


def test_checked_rejects_audit_event_type(tmp_path: Path) -> None:
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    with pytest.raises(ValueError, match=r"不得走 checked"):
        h.ews.append_event_checked(
            EventDraft(
                event_type="pep_denied",
                writer_id=WRITER,
                uuid_v7=str(uuid_utils.uuid7()),
                intent="x",
                decision="record",
            ),
            h.session(),
        )


def test_audit_rejects_non_whitelist_event_type(tmp_path: Path) -> None:
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    with pytest.raises(ValueError, match=r"白名单外事件"):
        h.ews.append_event_audit("route_decision", {}, h.session())


def test_seq_strict_increment_across_mixed_paths(tmp_path: Path) -> None:
    """审计与 checked 交错：两分片各链 seq 严格 +1，链各不断（LF-02 隔离）。"""
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    h.ews.append(h.draft(), h.session())  # 会话 seq 0
    h.ews.append_event_audit("commit_rejected", {"i": 1}, h.session())  # 审计 seq 0（A7：3006→_audit 臂）
    h.ews.append(h.draft(), h.session())  # 会话 seq 1
    assert [e.seq for e in h.shard_events()] == [0, 1]
    assert [e.seq for e in h.audit_events()] == [0]
    for events in (h.shard_events(), h.audit_events()):
        for previous, current in itertools.pairwise(events):
            assert current.prev_hash == jcs_sha256_hex(previous.to_json_dict())


def test_redaction_in_line_not_original_secret(tmp_path: Path) -> None:
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    h.ews.append(
        h.draft(intent=f"key is {SECRET}", payload={"note": [f"see {SECRET}"]}),
        h.session(),
    )
    text = h.shard_text()
    assert SECRET not in text
    assert "REDACTED<test-secret-pos" in text


def test_redactor_whitelist_by_shard_path(tmp_path: Path) -> None:
    """P11：白名单按 rule_id × 来源路径（分片路径）评估。"""
    redactor = RegexRedactor(
        _write_json(
            tmp_path / "rules" / "whitelist.json",
            {
                "rules": [
                    {
                        "rule_id": "test-secret",
                        "pattern": "sk-[a-z0-9]{8,}",
                        "whitelist": [f"events/{WRITER}.jsonl"],
                    }
                ]
            },
        )
    )
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    h.ews._redactor = redactor
    h.ews.append(h.draft(intent=f"key is {SECRET}"), h.session())
    assert SECRET in h.shard_text()


def test_causal_parent_hlc_observed(tmp_path: Path) -> None:
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    parent = HLC(1_700_000_100_000, 5)
    draft = h.draft()
    draft = draft.model_copy(update={"causal_parent_hlc": parent})
    h.ews.append(draft, h.session())
    event = h.shard_events()[0]
    assert event.causal_parent_hlc == parent
    assert event.hlc > parent  # observe 保证严格大于 parent


def test_persist_view_requires_objects_first(tmp_path: Path) -> None:
    """A3：引用对象未落盘 → persist_view 拒绝。"""
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    content_store = FsContentStore(h.repo)
    missing_ref = content_store.put(b"payload", "text", "text/plain")
    (h.repo / "objects" / missing_ref.hash).unlink()
    vo = ViewObject(
        refs=[missing_ref],
        tools_hash="0" * 64,
        model_params={"k": "v"},
        prompt_hash="1" * 64,
        assemble_policy_version="v0",
    )
    with pytest.raises(FileNotFoundError):
        h.ews.persist_view(vo, h.session())


def test_persist_view_happy_path(tmp_path: Path) -> None:
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    content_store = FsContentStore(h.repo)
    ref = content_store.put(b"payload", "text", "text/plain")
    vo = ViewObject(
        refs=[ref],
        tools_hash="0" * 64,
        model_params={"k": "v"},
        prompt_hash="1" * 64,
        assemble_policy_version="v0",
    )
    input_hash = h.ews.persist_view(vo, h.session())
    assert (h.repo / "views" / f"{input_hash}.json").exists()
    assert FsViewStore(h.repo).get(input_hash) == vo


def test_e2e_deny_then_policy_change_allow_continuity(tmp_path: Path) -> None:
    """E2E：先拒后放行——3001=actor 自落，与会话事件同分片链连续（A7）；
    治理/审计分片保持零事件（LF-02 收窄到 3004-3013 治理词隔离）。"""
    h = Harness(tmp_path, _pdp_denying(tmp_path))
    with pytest.raises(PolicyRejected):
        h.ews.append(h.draft(), h.session())
    h2 = Harness(tmp_path, _pdp_allowing(tmp_path))
    receipt = h2.ews.append(h.draft(), h.session())
    assert receipt.affected_event_ids
    events = h2.shard_events()
    assert [e.event_type for e in events] == ["pep_denied", "route_decision"]
    assert [e.seq for e in events] == [0, 1]
    assert events[0].prev_hash == GENESIS_PREV_HASH
    assert events[1].prev_hash == jcs_sha256_hex(events[0].to_json_dict())  # 链连续
    assert h2.audit_events() == []


def test_torn_tail_append_self_heals_and_continues(tmp_path: Path) -> None:
    """写前截断自愈（D1）：手工撕裂尾部后 append 成功且 seq 连续。"""
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    h.ews.append(h.draft(), h.session())
    shard = h.repo / "events" / f"{WRITER}.jsonl"
    with shard.open("ab") as f:
        f.write(b'{"torn": ')  # 撕裂行
    receipt = h.ews.append(h.draft(), h.session())
    assert receipt.affected_event_ids
    assert [e.seq for e in h.shard_events()] == [0, 1]


def test_prev_hash_computed_from_raw_line_golden_sample(tmp_path: Path) -> None:
    """LF-05 金样本：prev_hash 基于前行**原始行**（loads_strict(line)），
    非 parse→upcast→to_json_dict 的 roundtrip 值——与重放侧链校验同口径。

    历史行省略可选字段（缺省形态）时 roundtrip 会补默认值 → 字节漂移；
    写读两侧一旦不同口径，schema 演进引入补默认值即大面积假断裂。
    """
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    historical = {
        "schema_version": 1,
        "event_type": "route_decision",
        "hlc": {"wall_ms": 100, "logical": 0},
        "seq": 0,
        "writer_id": WRITER,
        "uuid_v7": "01900000-0000-7000-8000-00000000c001",
        "intent": "historical-minimal",
        "decision": "record",
        "prev_hash": GENESIS_PREV_HASH,
    }  # 省略 causal_parent_hlc / approval_ref / output_kind / call_id / payload 等缺省字段
    shard = h.repo / "events" / f"{WRITER}.jsonl"
    shard.parent.mkdir(parents=True, exist_ok=True)
    shard.write_text(
        json.dumps(historical, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    h.ews.append(h.draft(), h.session())
    events = h.shard_events()
    raw_lines = list(h.event_store.iter_lines(WRITER))
    assert events[-1].prev_hash == jcs_sha256_hex(loads_strict(raw_lines[0]))


def test_generated_event_materialized(tmp_path: Path) -> None:
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    draft = h.draft(event_type="generated_output", intent="judge")
    draft = draft.model_copy(
        update={
            "output_kind": "text",
            "input_hash": "2" * 64,
            "model": "human",
            "prompt_version": "manual",
            "output_hash": "3" * 64,
        }
    )
    h.ews.append(draft, h.session())
    events = h.shard_events()
    assert events[0].event_type == "generated_output"
    assert events[0].model == "human"
    assert events[0].output_hash == "3" * 64
