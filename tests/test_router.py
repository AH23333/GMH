"""Router 证人（B1，DM-07 挂位）：确定性路由 + 0001 落账同源。

全真实组件集成（真 PEP+PDP+EWS+Store）：首匹配/default/fnmatch 通配/
0001 actor 自落（A7）payload 三键/同键同果确定性/落账被拒=路由未决。
"""

import json
from pathlib import Path

import uuid_utils

from harness.governance.pdp import RuleBasedPDP
from harness.governance.pep import PEP
from harness.governance.router import Router, RouteRule
from harness.session import SessionContext
from harness.substrate.clock import LocalHlc
from harness.substrate.content_store import FsContentStore
from harness.substrate.event_store import JsonlEventStore
from harness.substrate.redactor import RegexRedactor
from harness.substrate.view_store import FsViewStore
from harness.substrate.writer_registry import WriterRegistry, WriterSpec
from harness.versioning.event_write_service import EventWriteService

WRITER = "intermediary"


def _write_json(path: Path, table: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(table, ensure_ascii=False), encoding="utf-8")
    return path


class Harness:
    """真实组件全装配（bootstrap 装配序的测试内复刻，与 test_event_write_service 同款）。"""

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
            pep=PEP(pdp, registry),
            event_store=self.event_store,
            content_store=FsContentStore(self.repo),
            view_store=FsViewStore(self.repo),
            clock=self.clock,
            redactor=RegexRedactor(
                _write_json(tmp_path / "rules" / "secrets.json", {"rules": []})
            ),
        )
        self.pep = self.ews._pep
        self.pep.bind_audit_sink(self.ews)

    def session(self, writer_id: str = WRITER) -> SessionContext:
        return SessionContext(session_id="sess-1", writer_id=writer_id)


def _pdp_allowing(tmp_path: Path, writer: str = WRITER) -> RuleBasedPDP:
    return RuleBasedPDP(
        _write_json(
            tmp_path / "policies" / "permissions.json",
            {
                "default": "deny",
                "rules": [
                    {"actor": writer, "action": "write_event", "resource": "*", "result": "allow"}
                ],
            },
        )
    )


def _pdp_denying(tmp_path: Path) -> RuleBasedPDP:
    return RuleBasedPDP(
        _write_json(tmp_path / "policies" / "deny.json", {"default": "deny", "rules": []})
    )


def test_first_match_wins(tmp_path: Path) -> None:
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    router = Router(
        rules=(
            RouteRule(pattern="doc-*", target="writer-a"),
            RouteRule(pattern="doc-urgent", target="writer-b"),
        ),
        default="writer-c",
        ews=h.ews,
    )
    assert router.decide("doc-urgent", h.session()) == "writer-a"  # 顺序首匹配


def test_default_when_no_match(tmp_path: Path) -> None:
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    router = Router(
        rules=(RouteRule(pattern="doc-*", target="writer-a"),),
        default="writer-c",
        ews=h.ews,
    )
    assert router.decide("misc-item", h.session()) == "writer-c"


def test_fnmatch_wildcard(tmp_path: Path) -> None:
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    router = Router(
        rules=(RouteRule(pattern="task-?-*", target="worker-pool"),),
        default="main",
        ews=h.ews,
    )
    assert router.decide("task-7-edit", h.session()) == "worker-pool"


def test_route_lands_0001_in_actor_shard(tmp_path: Path) -> None:
    """0001=●×4 actor 自落（A7）：落当前会话分片，payload 记 key/target/命中规则。"""
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    router = Router(
        rules=(RouteRule(pattern="doc-*", target="writer-a"),),
        default="writer-c",
        ews=h.ews,
    )
    router.decide("doc-x", h.session())
    events = list(h.event_store.read_shard(WRITER))
    assert [e.event_type for e in events] == ["0001"]
    assert events[0].payload == {
        "key": "doc-x",
        "target": "writer-a",
        "matched_rule": "doc-*",
    }
    assert events[0].intent == "route doc-x -> writer-a"


def test_route_deterministic_same_key_same_target(tmp_path: Path) -> None:
    """确定性执行：同键两次路由同目标（各自落账，判定账可见两次）。"""
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    router = Router(rules=(), default="writer-c", ews=h.ews)
    first = router.decide("doc-x", h.session())
    second = router.decide("doc-x", h.session())
    assert first == second == "writer-c"
    events = list(h.event_store.read_shard(WRITER))
    assert len(events) == 2
    assert events[0].payload["target"] == events[1].payload["target"]


def test_route_denied_means_undecided(tmp_path: Path) -> None:
    """路由决策账被 PEP 拒 → 路由结果视为未决（同源构造保证，不吞异常）。"""
    h = Harness(tmp_path, _pdp_denying(tmp_path))
    router = Router(rules=(), default="writer-c", ews=h.ews)
    try:
        router.decide("doc-x", h.session())
    except Exception:
        pass
    else:
        raise AssertionError("PDP 全拒时 0001 落账必须失败（路由未决）")


def test_router_rejects_empty_default(tmp_path: Path) -> None:
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    try:
        Router(rules=(), default="", ews=h.ews)
    except ValueError:
        pass
    else:
        raise AssertionError("default 不得为空")


def test_route_uuids_independent(tmp_path: Path) -> None:
    """0001 各次落账 uuid 独立（uuid_v7 生成器，不引入新 ID 发生器）。"""
    h = Harness(tmp_path, _pdp_allowing(tmp_path))
    router = Router(rules=(), default="writer-c", ews=h.ews)
    router.decide("a", h.session())
    router.decide("b", h.session())
    events = list(h.event_store.read_shard(WRITER))
    assert events[0].uuid_v7 != events[1].uuid_v7
    assert uuid_utils.uuid7() is not None  # 生成器存活（导入面冒烟）
