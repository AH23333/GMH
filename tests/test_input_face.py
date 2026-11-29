"""批次⑤b 证人：中介会话输入面（对话流①+装配策略 v1+Router 生产收口）。

真源锚点：
- 评审 §4 L78 介入与引导三流①：对话流——默认入口用户消息回合间到达，
  经装配 0002 引用入账（先于模型调用），对话本身即引导；
- 评审 §3 4018 行：到达语义=回合中到达记 4018（已实装），回合间到达=
  常规输入（0002 承载）；
- 评审 §3 0001 行：路由决策=输入归属角色的路由判定账（●×4 确定型）；
- 二次 §4.1：策略改动必须换版本串（v1 换串合规）；§1.1 L144 0002
  五元封闭（消息经视图 input_hash 引用入账，五元不加键）；
- 四次矩阵 router 行：自动生产者完整收口随输入面批次[中介会话 run
  链路扩展]；warning_engine 行：消费面=中介判断流[后续批次接线]
  （拍板 2026-11-29：⑤b=输入面三件，中介判断流单开 ⑤b2）。
"""

import json
from pathlib import Path

import pytest
import uuid_utils

from harness.bootstrap import admit_message, bootstrap, init_repo, new_session
from harness.context.assemble_service import ASSEMBLE_POLICY_VERSION, render_event
from harness.integration.cli import main
from harness.protocol.canonical import sha256_hex
from harness.protocol.event import EventDraft
from harness.protocol.refs import ContentRef
from harness.runtime.agent_loop import AgentLoop
from harness.runtime.tool_dispatcher import ToolDispatcher
from harness.session import SessionContext


def _seed_events(app, session, intents: list[str]) -> None:
    for intent in intents:
        app.ews.append_event_checked(
            EventDraft(
                event_type="0001",
                writer_id="main",
                uuid_v7=str(uuid_utils.uuid7()),
                intent=intent,
            ),
            session,
        )


def _object_text(repo: Path, ref: ContentRef) -> str:
    return (repo / "objects" / ref.hash).read_text(encoding="utf-8")


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    return init_repo(tmp_path / "repo")


class TestAssemblePolicyV1:
    """策略 v1（对话流①）：消息行置尾必进、事件余量尾优先、版本串换新。"""

    def test_message_line_at_view_tail_and_0002_five_keys(
        self, repo: Path
    ) -> None:
        """消息行置视图尾（最新位）+0002 五元封闭（消息经视图入账不加键）。"""
        app = bootstrap(repo)
        session = new_session(app)
        _seed_events(app, session, ["q1", "q2"])
        message = "你好，帮我查一下"
        result = app.assemble.assemble(10_000, session, message=message)
        refs = result.view.refs
        assert len(refs) == 3  # 两事件行 + 消息行
        assert _object_text(repo, refs[-1]) == f"[user] {message}"  # 尾=最新位
        assert "q1" in _object_text(repo, refs[0])  # 事件保持全序（旧→新）
        assert "q2" in _object_text(repo, refs[1])
        assert len(result.selected_uuids) == 2  # 消息非事件，不占 selected_uuids
        select = next(
            e for e in app.event_store.read_shard("main") if e.event_type == "0002"
        )
        assert set(select.payload) == {
            "input_hash",
            "selected_count",
            "budget_chars",
            "estimated_chars",
            "assemble_policy_version",
        }  # 五元封闭：消息入账经 input_hash（视图承载），不加键
        assert select.payload["selected_count"] == 3
        assert select.payload["input_hash"] == result.input_hash
        assert select.payload["assemble_policy_version"] == ASSEMBLE_POLICY_VERSION
        assert ASSEMBLE_POLICY_VERSION == "assemble-v1-message-2026-11-29"  # 版本串换新

    def test_message_alone_in_empty_ledger(self, repo: Path) -> None:
        """空账 + 消息：视图仅消息行（合法；对话流即引导）。"""
        app = bootstrap(repo)
        session = new_session(app)
        result = app.assemble.assemble(10_000, session, message="首条消息")
        assert len(result.view.refs) == 1
        assert _object_text(repo, result.view.refs[0]) == "[user] 首条消息"
        assert result.selected_uuids == ()

    def test_message_over_budget_fails_closed(self, repo: Path) -> None:
        """消息行超预算：显式拒（一等入口不截断不静默丢弃）。"""
        app = bootstrap(repo)
        session = new_session(app)
        with pytest.raises(ValueError, match="超预算"):
            app.assemble.assemble(3, session, message="很长很长很长的消息")
        assert not [
            e for e in app.event_store.read_shard("main") if e.event_type == "0002"
        ]  # 决策未落（fail-closed 先于落盘）

    def test_empty_message_rejected(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        with pytest.raises(ValueError, match="不得为空"):
            app.assemble.assemble(10_000, session, message="")

    def test_events_fill_remaining_budget_after_message(self, repo: Path) -> None:
        """预算余量：消息必进，事件以余量尾优先（最新事件先入选）。"""
        app = bootstrap(repo)
        session = new_session(app)
        _seed_events(app, session, ["q1", "q2", "q3"])
        newest = app.query.events_of_type("0001")[-1]
        message = "hi"
        budget = app.token_estimator.estimate_chars(f"[user] {message}") + (
            app.token_estimator.estimate_chars(render_event(newest))
        )
        result = app.assemble.assemble(budget, session, message=message)
        assert result.selected_uuids == (newest.uuid_v7,)  # 仅最新事件入选
        assert _object_text(repo, result.view.refs[-1]) == "[user] hi"  # 消息行照进

    def test_message_redacted_lf01(self, repo: Path) -> None:
        """消息行经 persist_content 过 Redactor（LF-01 同路径）：秘密不入库。"""
        (repo / "rules" / "secrets.json").write_text(
            json.dumps(
                {"rules": [{"rule_id": "test.sk", "pattern": "sk-[a-z0-9]{8,}"}]},
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        app = bootstrap(repo)  # 规则先写再装配（bootstrap 构造期加载）
        session = new_session(app)
        result = app.assemble.assemble(
            10_000, session, message="密钥 sk-abcdef123456 泄漏了"
        )
        text = _object_text(repo, result.view.refs[-1])
        assert "sk-abcdef123456" not in text  # 秘密不入对象库
        assert "REDACTED<test.sk-pos" in text

    def test_determinism_with_message(self, tmp_path: Path) -> None:
        """A/B 双仓确定性：同事件形态+同消息+同预算 → 同 input_hash。"""
        hashes = []
        for sub in ("a", "b"):
            sub_repo = init_repo(tmp_path / f"repo-{sub}")
            app = bootstrap(sub_repo)
            session = new_session(app)
            _seed_events(app, session, ["q1"])
            result = app.assemble.assemble(10_000, session, message="同一条消息")
            hashes.append(result.input_hash)
        assert hashes[0] == hashes[1]


class TestRouterProductionFace:
    """Router 生产收口（四次矩阵 router 行）：0001 自此有生产触发源。"""

    def test_admit_message_ledgers_0001_self_route(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        target = admit_message(app, session, "hello")
        assert target == "main"  # 阶段 0 自路由（default=装配 writer）
        routes = app.query.events_of_type("0001")
        assert len(routes) == 1
        payload = routes[0].payload
        assert payload["key"] == sha256_hex(b"hello")[:16]
        assert payload["target"] == "main"
        assert payload["matched_rule"] == "default"

    def test_admit_message_key_deterministic(self, repo: Path) -> None:
        """同消息同键（确定性执行）；异消息异键。"""
        app = bootstrap(repo)
        session = new_session(app)
        admit_message(app, session, "same")
        admit_message(app, session, "same")
        admit_message(app, session, "other")
        routes = app.query.events_of_type("0001")
        assert len(routes) == 3
        assert routes[0].payload["key"] == routes[1].payload["key"]
        assert routes[2].payload["key"] != routes[0].payload["key"]

    def test_admit_message_empty_rejected(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        with pytest.raises(ValueError, match="不得为空"):
            admit_message(app, session, "")


class TestAgentLoopMessageChannel:
    """消息经图驱动进装配（LoopState.message → step_assemble → 策略 v1）。"""

    def test_run_turn_passes_message_through_graph(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        reply_ref = app.content_store.put("收到，这是纯文本回应".encode(), "text")

        class StubModelPort:
            def invoke(self, input_hash: str, s: SessionContext) -> EventDraft:
                return EventDraft(
                    event_type="0003",
                    writer_id=s.writer_id,
                    uuid_v7=str(uuid_utils.uuid7()),
                    intent="respond",
                    output_kind="text",
                    input_hash=input_hash,
                    model="stub",
                    prompt_version="p1",
                    output_hash=reply_ref.hash,
                )

        loop = AgentLoop(
            assemble=app.assemble,
            model_port=StubModelPort(),  # type: ignore[arg-type]
            dispatcher=ToolDispatcher(app.ews, {}),
            ews=app.ews,
            query=app.query,
            content_store=app.content_store,
        )
        message = "第二轮指令"
        outcome = loop.run_turn(10_000, session, message=message)
        assert outcome.judgment_uuid != ""
        select = next(
            e for e in app.event_store.read_shard("main") if e.event_type == "0002"
        )
        vo = app.view_store.get(str(select.payload["input_hash"]))
        assert _object_text(repo, vo.refs[-1]) == f"[user] {message}"  # 视图尾=消息
        judgments = app.query.events_of_type("0003")
        assert judgments[-1].uuid_v7 == outcome.judgment_uuid


class TestCliInputFace:
    """CLI 面：--message/--message-file 互斥、空消息 fail-closed。"""

    def test_message_and_message_file_mutually_exclusive(
        self, repo: Path
    ) -> None:
        with pytest.raises(SystemExit) as excinfo:
            main(["run", str(repo), "--message", "a", "--message-file", "f"])
        assert excinfo.value.code == 2

    def test_message_reaches_credential_check(
        self,
        repo: Path,
        capsys: pytest.CaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """"--message 解析成功走到凭据校验（缺凭据 exit 2，消息不阻路）。"""
        monkeypatch.delenv("BAILU_API_KEY", raising=False)
        code = main(["run", str(repo), "--message", "hi"])
        captured = capsys.readouterr()
        assert code == 2
        assert "凭据" in captured.err

    def test_empty_message_file_rejected_before_credentials(
        self,
        repo: Path,
        capsys: pytest.CaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """空消息文件：先于凭据校验即拒（fail-closed，不静默当无消息跑）。"""
        monkeypatch.delenv("BAILU_API_KEY", raising=False)
        empty = repo.parent / "empty.txt"
        empty.write_text("", encoding="utf-8")
        code = main(["run", str(repo), "--message-file", str(empty)])
        captured = capsys.readouterr()
        assert code == 2
        assert "不得为空" in captured.err

    def test_missing_message_file_rejected(
        self, repo: Path, capsys: pytest.CaptureFixture
    ) -> None:
        code = main(["run", str(repo), "--message-file", "no-such-file.txt"])
        captured = capsys.readouterr()
        assert code == 2
        assert "no-such-file.txt" in captured.err
