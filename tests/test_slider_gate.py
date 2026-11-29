"""P24 滑轨闸证人（批次④，拍板 2026-11-29）。

真源：二次 §5.1 L315-338（判定路径/迁移表/D17 链序：身份→授权→策略）+
三次 L87/L535/图 4-1（IntegrationCLI 档位锚点；PEP 责任链 ①-⑤ 不动
不加臂）+ 四次 L231（P24 落地项）。拍板语义逐条落证人：

- 闸位=PDP decide 之后（⑤策略层）：slider 系策略层档位
  （decision_source=mode）非授权层，不前置于域表判定（D17）；
- 三档最小语义：auto/None=关闸透传；gatekeeper=仅真值表产线三结果词
  （GATEKEEPER_WORDS，H-H2 契约）挂起；manual=checked 路径全量挂起；
- 挂起=approval_required 落 3002（reason_code=slider-manual-required，
  payload 增 slider 键）→ 中断等待批准非拒绝：AgentLoop 熔断计数只计
  deny（二次 L508），挂起不熔断不计数；
- 闸只收紧不放松：deny 不受档位软化；approval_ref 批准链放行不经闸
  （挂起→批准→重放闭环）。
"""

import io
import json
import sys
from pathlib import Path

import pytest
import uuid_utils

from harness.bootstrap import bootstrap, init_repo, new_session
from harness.governance.pep import PEP
from harness.integration.cli import main
from harness.protocol.canonical import JSONValue
from harness.protocol.decision import Decision
from harness.protocol.event import EventDraft
from harness.protocol.refs import ApprovalRef
from harness.runtime.agent_loop import AgentLoop, LoopFused
from harness.runtime.tool_dispatcher import ToolDispatcher
from harness.session import SLIDER_LEVELS, SessionContext
from harness.substrate.writer_registry import WriterRegistry, WriterSpec
from harness.versioning.event_write_service import PolicyRejected


def _registry() -> WriterRegistry:
    registry = WriterRegistry()
    for writer_id in ("intermediary", "worker-a"):
        registry.register(
            WriterSpec(
                writer_id=writer_id,
                shard_path=f"events/{writer_id}.jsonl",
                permission_domain="main",
            )
        )
    return registry


def _draft(
    writer_id: str = "intermediary", event_type: str = "0001"
) -> EventDraft:
    return EventDraft(
        event_type=event_type,
        writer_id=writer_id,
        uuid_v7=str(uuid_utils.uuid7()),
        intent="test-intent",
    )


def _session(
    writer_id: str = "intermediary", slider: str | None = None
) -> SessionContext:
    return SessionContext(
        session_id="sess-1", writer_id=writer_id, slider=slider
    )


class StubPDP:
    def __init__(self, decision: Decision) -> None:
        self.decision = decision
        self.calls: list[tuple[str, str, str]] = []

    def decide(
        self,
        actor: str,
        action: str,
        resource: str,
        view_ref: str | None = None,
    ) -> Decision:
        self.calls.append((actor, action, resource))
        return self.decision


class RecordingSink:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, JSONValue], SessionContext]] = []

    def append_event_audit(
        self,
        event_type: str,
        payload: dict[str, JSONValue],
        session: SessionContext,
    ) -> object:
        self.calls.append((event_type, payload, session))
        return None


class _AlwaysGrant:
    """批准引用查真桩：任何 granted_id 均有效（approval_ref 旁路证人用）。"""

    def __call__(self, granted_id: str) -> bool:
        return True


def _allow_pdp() -> StubPDP:
    return StubPDP(Decision(result="allow", decision_source="rule"))


def _pep(
    pdp: StubPDP, sink: RecordingSink, grant_lookup: object | None = None
) -> PEP:
    pep = PEP(pdp, _registry(), grant_lookup)  # type: ignore[arg-type]
    pep.bind_audit_sink(sink)
    return pep


class TestSliderGateSemantics:
    """闸位语义（轻量桩：PEP+StubPDP+RecordingSink）。"""

    @pytest.mark.parametrize("slider", [None, "auto"])
    def test_auto_and_none_close_gate(self, slider: str | None) -> None:
        """auto/None：闸关闭，产线三结果词照常放行（现行为透传）。"""
        sink = RecordingSink()
        decision = _pep(_allow_pdp(), sink).check(
            _draft(event_type="2001"), _session(slider=slider)
        )
        assert decision.result == "allow"
        assert sink.calls == []

    @pytest.mark.parametrize("event_type", ["2001", "2002", "2004"])
    def test_gatekeeper_suspends_production_words(
        self, event_type: str
    ) -> None:
        """gatekeeper：仅真值表产线三结果词（H-H2）挂起入 3002。"""
        sink = RecordingSink()
        draft = _draft(event_type=event_type)
        decision = _pep(_allow_pdp(), sink).check(
            draft, _session(slider="gatekeeper")
        )
        assert decision.result == "approval_required"
        assert decision.reason_code == "slider-manual-required"
        assert decision.decision_source == "mode"
        assert len(sink.calls) == 1
        emitted, payload, _ = sink.calls[0]
        assert emitted == "approval_required"
        assert payload["event_type"] == event_type
        assert payload["event_uuid_v7"] == draft.uuid_v7
        assert payload["reason_code"] == "slider-manual-required"
        assert payload["decision_source"] == "mode"
        assert payload["slider"] == "gatekeeper"
        assert payload["action"] == "w"  # 2001-2004 未列判定映射 → 默认 (w, self)
        assert payload["resource"] == "self"

    @pytest.mark.parametrize("event_type", ["0001", "2003", "4003"])
    def test_gatekeeper_passes_non_production_words(
        self, event_type: str
    ) -> None:
        """gatekeeper：非产线三结果词透传（2003 分歧观测=检测器机械产出，
        4003 治理单元=非真值表产线词，均不入 GATEKEEPER_WORDS）。"""
        sink = RecordingSink()
        decision = _pep(_allow_pdp(), sink).check(
            _draft(event_type=event_type), _session(slider="gatekeeper")
        )
        assert decision.result == "allow"
        assert sink.calls == []

    @pytest.mark.parametrize("event_type", ["0001", "0002", "2001", "4003"])
    def test_manual_suspends_all_checked_words(self, event_type: str) -> None:
        """manual：checked 路径全量挂起（策略层最严档）。"""
        sink = RecordingSink()
        decision = _pep(_allow_pdp(), sink).check(
            _draft(event_type=event_type), _session(slider="manual")
        )
        assert decision.result == "approval_required"
        assert decision.reason_code == "slider-manual-required"
        assert sink.calls[0][1]["slider"] == "manual"
        assert sink.calls[0][1]["event_type"] == event_type

    def test_canonical_name_resolved_for_gate_comparison(self) -> None:
        """词比较键统一解析：规范英文名（warning_unverified）构造期即规范化
        为 2001（EventDraft field_validator 三键归一），同受闸。"""
        sink = RecordingSink()
        decision = _pep(_allow_pdp(), sink).check(
            _draft(event_type="warning_unverified"), _session(slider="gatekeeper")
        )
        assert decision.result == "approval_required"
        assert sink.calls[0][1]["event_type"] == "2001"

    def test_deny_not_softened_by_slider(self) -> None:
        """闸只收紧不放松：PDP deny 在任何档位下仍 deny 落 3001。"""
        pdp = StubPDP(
            Decision(
                result="deny",
                reason_code="cross-capability-boundary",
                decision_source="rule",
            )
        )
        sink = RecordingSink()
        decision = _pep(pdp, sink).check(
            _draft(), _session(slider="manual")
        )
        assert decision.result == "deny"
        assert decision.reason_code == "cross-capability-boundary"
        assert len(sink.calls) == 1
        assert sink.calls[0][0] == "pep_denied"
        assert sink.calls[0][1]["reason_code"] == "cross-capability-boundary"

    def test_approval_ref_path_bypasses_gate(self) -> None:
        """批准链闭环：挂起→用户批准→带 approval_ref 重放 → 放行不经闸
        （manual 档下 decision_source=human 照常 allow，架构 8.3）。"""
        sink = RecordingSink()
        pep = _pep(_allow_pdp(), sink, _AlwaysGrant())
        draft = EventDraft(
            event_type="0001",
            writer_id="intermediary",
            uuid_v7=str(uuid_utils.uuid7()),
            intent="approved-replay",
            approval_ref=ApprovalRef(required_id="req-1", granted_id="grant-1"),
        )
        decision = pep.check(draft, _session(slider="manual"))
        assert decision.result == "allow"
        assert decision.decision_source == "human"
        assert sink.calls == []


class TestAgentLoopFuse:
    """挂起非拒绝：熔断计数只计 deny（bug 级修正的逐态证人）。"""

    def test_fuse_or_reraise_counts_only_deny(self) -> None:
        loop = AgentLoop(
            assemble=None,  # type: ignore[arg-type]
            model_port=None,  # type: ignore[arg-type]
            dispatcher=None,  # type: ignore[arg-type]
            ews=None,  # type: ignore[arg-type]
            query=None,  # type: ignore[arg-type]
            content_store=None,  # type: ignore[arg-type]
            max_denials=2,
        )
        suspend = PolicyRejected(
            Decision(
                result="approval_required",
                reason_code="slider-manual-required",
                decision_source="mode",
            )
        )
        deny = PolicyRejected(
            Decision(
                result="deny",
                reason_code="writer-mismatch",
                decision_source="rule",
            )
        )
        assert loop._fuse_or_reraise(suspend) is suspend
        assert loop._denials == 0
        assert loop._fuse_or_reraise(deny) is deny
        assert loop._denials == 1
        assert loop._fuse_or_reraise(suspend) is suspend  # 挂起不推进计数
        assert loop._denials == 1
        assert isinstance(loop._fuse_or_reraise(deny), LoopFused)  # 第 2 次 deny 熔断

    def test_manual_slider_suspends_assemble_without_fusing(
        self, tmp_path: Path
    ) -> None:
        """manual 档集成证人：装配步（0002）挂起冒 PolicyRejected 而非
        LoopFused（max_denials=1 下若挂起计数即熔断）；3002 已留痕。"""

        class _UnusedModelPort:
            def invoke(
                self, input_hash: str, session: SessionContext
            ) -> EventDraft:
                raise AssertionError("manual 档下装配步先挂起，模型不应被调")

        repo = init_repo(tmp_path / "repo")
        app = bootstrap(repo)
        session = new_session(app, slider="manual")
        loop = AgentLoop(
            assemble=app.assemble,
            model_port=_UnusedModelPort(),  # type: ignore[arg-type]
            dispatcher=ToolDispatcher(app.ews, {}),
            ews=app.ews,
            query=app.query,
            content_store=app.content_store,
            max_denials=1,
        )
        with pytest.raises(PolicyRejected) as excinfo:
            loop.run_turn(10_000, session)
        assert excinfo.value.decision.result == "approval_required"
        assert excinfo.value.decision.reason_code == "slider-manual-required"
        events = app.query.ordered_events()
        suspended = [e for e in events if e.event_type == "3002"]
        assert len(suspended) == 1
        assert suspended[0].payload["reason_code"] == "slider-manual-required"
        assert suspended[0].payload["slider"] == "manual"
        assert all(e.event_type != "0002" for e in events)  # 原事件未落盘


class TestSliderVocabulary:
    """档位封闭词表（DM-01 阶段 0 消费；非法档 fail-closed）。"""

    def test_levels_closed_vocabulary(self) -> None:
        assert SLIDER_LEVELS == ("auto", "gatekeeper", "manual")

    def test_invalid_slider_fails_closed(self) -> None:
        with pytest.raises(ValueError, match=r"封闭词表"):
            SessionContext(session_id="s", writer_id="w", slider="turbo")

    def test_new_session_passes_slider(self, tmp_path: Path) -> None:
        repo = init_repo(tmp_path / "repo")
        app = bootstrap(repo)
        assert new_session(app).slider is None
        assert new_session(app, slider="gatekeeper").slider == "gatekeeper"
        assert new_session(app, slider="manual").slider == "manual"


def _cli_draft(writer_id: str, event_type: str = "4003") -> str:
    return json.dumps(
        {
            "event_type": event_type,
            "writer_id": writer_id,
            "intent": "worker 写请求",
            "payload": {"unit_id": "u-1"},
        },
        ensure_ascii=False,
    )


def _read_events(root: Path, writer_id: str) -> list[dict]:
    shard = root / "events" / f"{writer_id}.jsonl"
    if not shard.exists():
        return []
    return [
        json.loads(line)
        for line in shard.read_text(encoding="utf-8").splitlines()
        if line
    ]


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    init_repo(root)
    return root


class TestCliSliderWorkerRequest:
    """CLI `--slider` 入口（三次 L535 IntegrationCLI 档位锚点）。"""

    def test_manual_suspends_4003_exit2_ledgers_3002(
        self,
        repo: Path,
        capsys: pytest.CaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.chdir(repo)
        monkeypatch.setattr(sys, "stdin", io.StringIO(_cli_draft("intermediary")))
        code = main(["worker-request", "intermediary", ".", "--slider", "manual"])
        captured = capsys.readouterr()
        assert code == 2
        assert "slider-manual-required" in captured.err
        events = _read_events(repo, "intermediary")
        assert [e["event_type"] for e in events] == ["3002"]
        payload = events[0]["payload"]
        assert payload["reason_code"] == "slider-manual-required"
        assert payload["decision_source"] == "mode"
        assert payload["slider"] == "manual"
        assert payload["event_type"] == "4003"

    def test_gatekeeper_passes_4003(
        self,
        repo: Path,
        capsys: pytest.CaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """4003 非产线三结果词：gatekeeper 档照常落账（闸只收产线词）。"""
        monkeypatch.chdir(repo)
        monkeypatch.setattr(sys, "stdin", io.StringIO(_cli_draft("intermediary")))
        code = main(
            ["worker-request", "intermediary", ".", "--slider", "gatekeeper"]
        )
        captured = capsys.readouterr()
        assert code == 0, captured.err
        assert [e["event_type"] for e in _read_events(repo, "intermediary")] == [
            "4003"
        ]

    def test_gatekeeper_suspends_2001(
        self,
        repo: Path,
        capsys: pytest.CaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.chdir(repo)
        monkeypatch.setattr(sys, "stdin", io.StringIO(_cli_draft("intermediary", "2001")))
        code = main(
            ["worker-request", "intermediary", ".", "--slider", "gatekeeper"]
        )
        capsys.readouterr()
        assert code == 2
        events = _read_events(repo, "intermediary")
        assert [e["event_type"] for e in events] == ["3002"]
        assert events[0]["payload"]["slider"] == "gatekeeper"
        assert events[0]["payload"]["event_type"] == "2001"

    def test_invalid_slider_rejected_by_argparse(
        self, repo: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(repo)
        monkeypatch.setattr(sys, "stdin", io.StringIO(_cli_draft("intermediary")))
        with pytest.raises(SystemExit) as excinfo:
            main(["worker-request", "intermediary", ".", "--slider", "turbo"])
        assert excinfo.value.code == 2


class TestCliSliderRun:
    def test_run_slider_accepted_reaches_credential_check(
        self,
        repo: Path,
        capsys: pytest.CaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """"--slider manual 被解析并走到凭据校验（缺凭据 exit 2）。"""
        monkeypatch.chdir(repo)
        monkeypatch.delenv("BAILU_API_KEY", raising=False)
        code = main(["run", ".", "--slider", "manual"])
        captured = capsys.readouterr()
        assert code == 2
        assert "凭据" in captured.err

    def test_run_invalid_slider_rejected(
        self, repo: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(repo)
        with pytest.raises(SystemExit) as excinfo:
            main(["run", ".", "--slider", "turbo"])
        assert excinfo.value.code == 2
