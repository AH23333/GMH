"""AgentLoop 证人（L5 切片 B：执行内核主循环；蓝图 §8.2 时序 AL 段）。

- run_turn 经 langgraph 图驱动（蓝图 §3 agent_loop.py 注释"驱动 LangGraph
  图"）：装配 → 模型 →（工具指令 → tool_call → dispatch → tool_result →
  重装配）→ … → 纯文本裁决收束；
- P1：assemble_select 先于模型输出落盘（决策先于模型，蓝图 §8.2 要点）；
- deny 熔断 N=5（架构钉死）：PolicyRejected 实例级累计达 N 抛 LoopFused
  （v0 钉死：不清零——熔断即"本 loop 实例不再可信"，重建 loop 即重置）；
- 工具轮上限 DEFAULT_MAX_TOOL_ROUNDS=8：模型持续出工具指令时防打转
  （终态 judgment 已落但无配对 tool_call 属合法终态：循环预算耗尽）；
- 工具指令 v0 文本协议：模型输出为 JSON 对象 {"tool": str, "args": dict}
  即工具指令，否则纯文本裁决。
"""

import json
from pathlib import Path
from typing import Any

import pytest
import uuid_utils

from harness.bootstrap import bootstrap, init_repo, new_session
from harness.context.assemble_service import AssembleService
from harness.protocol.event import EventDraft
from harness.runtime.agent_loop import (
    DEFAULT_MAX_TOOL_ROUNDS,
    AgentLoop,
    LoopFused,
    TurnOutcome,
)
from harness.runtime.model_port import ModelPort
from harness.runtime.tool_dispatcher import ToolDispatcher
from harness.session import SessionContext
from harness.substrate.content_store import ContentStore
from harness.versioning.event_write_service import (
    EventWriteService,
    PolicyRejected,
)
from harness.versioning.query_service import QueryService

TOOL_INSTRUCTION = '{"tool": "echo", "args": {"text": "你好"}}'


class StubModelPort:
    """桩模型端口：按脚本序列输出文本（工具指令或纯裁决），与 ModelPort 同构。"""

    def __init__(self, content_store: ContentStore, outputs: list[str]) -> None:
        self._content = content_store
        self._outputs = list(outputs)
        self.calls = 0

    def invoke(self, input_hash: str, session: SessionContext) -> EventDraft:
        text = self._outputs[min(self.calls, len(self._outputs) - 1)]
        self.calls += 1
        ref = self._content.put(text.encode("utf-8"), "text")
        return EventDraft(
            event_type="intermediary_judgment",
            writer_id=session.writer_id,
            uuid_v7=str(uuid_utils.uuid7()),
            intent="respond",
            decision="allow",
            output_kind="text",
            input_hash=input_hash,
            model="stub-model",
            prompt_version="stub-v0",
            output_hash=ref.hash,
        )


def echo_tool(args: dict[str, Any], session: SessionContext) -> str:
    return "echo: " + str(args.get("text", ""))


def make_loop(
    tmp_path: Path,
    outputs: list[str],
    *,
    max_denials: int = 5,
    max_tool_rounds: int = DEFAULT_MAX_TOOL_ROUNDS,
) -> tuple[Any, AgentLoop, SessionContext]:
    repo = init_repo(tmp_path / "repo")
    app = bootstrap(repo)
    session = new_session(app)
    stub = StubModelPort(app.content_store, outputs)
    loop = AgentLoop(
        assemble=app.assemble,
        model_port=stub,
        dispatcher=ToolDispatcher(app.content_store, {"echo": echo_tool}),
        ews=app.ews,
        query=app.query,
        content_store=app.content_store,
        max_denials=max_denials,
        max_tool_rounds=max_tool_rounds,
    )
    return app, loop, session


def event_types(app: Any) -> list[str]:
    return [event.event_type for event in app.query.ordered_events()]


class TestSingleTurn:
    def test_p1_assemble_select_precedes_judgment(self, tmp_path: Path) -> None:
        """P1：assemble_select 先于 intermediary_judgment 落盘。"""
        app, loop, session = make_loop(tmp_path, ["最终裁决：一切正常"])
        loop.run_turn(10_000, session)
        types = event_types(app)
        assert "assemble_select" in types
        assert "intermediary_judgment" in types
        assert types.index("assemble_select") < types.index("intermediary_judgment")

    def test_text_only_turn_no_tool_events(self, tmp_path: Path) -> None:
        """纯文本输出：无 tool_call / tool_result，tool_rounds=0。"""
        app, loop, session = make_loop(tmp_path, ["最终裁决：通过"])
        outcome = loop.run_turn(10_000, session)
        assert isinstance(outcome, TurnOutcome)
        assert outcome.tool_rounds == 0
        types = event_types(app)
        assert "tool_call" not in types
        assert "tool_result" not in types

    def test_outcome_judgment_uuid_is_real_event(self, tmp_path: Path) -> None:
        """TurnOutcome.judgment_uuid 指向事件流中真实事件。"""
        app, loop, session = make_loop(tmp_path, ["最终裁决：收束"])
        outcome = loop.run_turn(10_000, session)
        uuids = {event.uuid_v7 for event in app.query.ordered_events()}
        assert outcome.judgment_uuid in uuids

    def test_session_writer_on_all_non_audit_events(self, tmp_path: Path) -> None:
        """落盘事件 writer = 会话 writer（PEP writer-mismatch 看护）。"""
        app, loop, session = make_loop(tmp_path, ["最终裁决：署名"])
        loop.run_turn(10_000, session)
        for event in app.query.ordered_events():
            if event.event_type in (
                "assemble_select",
                "intermediary_judgment",
                "tool_call",
                "tool_result",
            ):
                assert event.writer_id == session.writer_id


class TestToolRound:
    def test_tool_instruction_round_pairs_events(self, tmp_path: Path) -> None:
        """工具指令轮：tool_call + tool_result 成对落盘且 call_id 配对。"""
        app, loop, session = make_loop(tmp_path, [TOOL_INSTRUCTION, "完成"])
        outcome = loop.run_turn(10_000, session)
        assert outcome.tool_rounds == 1
        calls = app.query.events_of_type("tool_call")
        results = app.query.events_of_type("tool_result")
        assert len(calls) == 1
        assert len(results) == 1
        assert results[0].call_id == calls[0].uuid_v7
        assert calls[0].call_id == calls[0].uuid_v7  # tool_call 自指不变量

    def test_tool_result_reassembled_into_next_view(self, tmp_path: Path) -> None:
        """工具结果进下一轮装配上下文（下一模型调用的视图含 tool_result 行）。"""
        app, loop, session = make_loop(tmp_path, [TOOL_INSTRUCTION, "完成"])
        loop.run_turn(10_000, session)
        selects = app.query.events_of_type("assemble_select")
        assert len(selects) == 2  # 两轮装配：工具轮后重装配

    def test_tool_then_final_judgment(self, tmp_path: Path) -> None:
        """指令 → 工具 → 重装配 → 纯文本收束：最终 judgment 是文本裁决。"""
        app, loop, session = make_loop(tmp_path, [TOOL_INSTRUCTION, "工具完成，收束"])
        outcome = loop.run_turn(10_000, session)
        judgments = app.query.events_of_type("intermediary_judgment")
        assert len(judgments) == 2
        final = judgments[-1]
        assert outcome.judgment_uuid == final.uuid_v7

    def test_tool_rounds_fuse_at_max(self, tmp_path: Path) -> None:
        """模型持续出工具指令：达 max_tool_rounds 防打转停（无超限 tool_call）。"""
        app, loop, session = make_loop(
            tmp_path, [TOOL_INSTRUCTION], max_tool_rounds=2
        )
        outcome = loop.run_turn(10_000, session)
        assert outcome.tool_rounds == 2
        assert len(app.query.events_of_type("tool_call")) == 2
        assert len(app.query.events_of_type("tool_result")) == 2

    def test_tool_error_result_feed_back_loop(self, tmp_path: Path) -> None:
        """工具 is_error 结果照常落盘喂回（未知工具→error 文本→下一轮装配）。"""
        app, loop, session = make_loop(
            tmp_path,
            ['{"tool": "no_such_tool", "args": {}}', "收到错误，收束"],
        )
        outcome = loop.run_turn(10_000, session)
        assert outcome.tool_rounds == 1
        results = app.query.events_of_type("tool_result")
        assert len(results) == 1
        assert results[0].payload is not None
        assert results[0].payload["is_error"] is True


class TestDenyFuse:
    def make_denied_repo(self, tmp_path: Path) -> Any:
        """全 deny 权限表仓库（default deny、零规则）。"""
        repo = init_repo(tmp_path / "repo")
        policy = repo / "policies" / "permissions.json"
        policy.write_text(
            json.dumps({"default": "deny", "rules": []}, ensure_ascii=False),
            encoding="utf-8",
        )
        return bootstrap(repo)

    def test_deny_counted_then_fused(self, tmp_path: Path) -> None:
        """deny 熔断 N=3：前 2 次 PolicyRejected 冒出，第 3 次 LoopFused。"""
        app = self.make_denied_repo(tmp_path)
        session = new_session(app)
        loop = AgentLoop(
            assemble=app.assemble,
            model_port=StubModelPort(app.content_store, ["x"]),
            dispatcher=ToolDispatcher(app.content_store, {}),
            ews=app.ews,
            query=app.query,
            content_store=app.content_store,
            max_denials=3,
        )
        with pytest.raises(PolicyRejected):
            loop.run_turn(10_000, session)
        with pytest.raises(PolicyRejected):
            loop.run_turn(10_000, session)
        with pytest.raises(LoopFused) as fused:
            loop.run_turn(10_000, session)
        assert fused.value.denials == 3

    def test_fused_denials_accumulate_across_steps(self, tmp_path: Path) -> None:
        """denials 实例级累计（跨回合不清零，v0 钉死）。"""
        app = self.make_denied_repo(tmp_path)
        session = new_session(app)
        loop = AgentLoop(
            assemble=app.assemble,
            model_port=StubModelPort(app.content_store, ["x"]),
            dispatcher=ToolDispatcher(app.content_store, {}),
            ews=app.ews,
            query=app.query,
            content_store=app.content_store,
            max_denials=2,
        )
        with pytest.raises(PolicyRejected):
            loop.run_turn(10_000, session)
        with pytest.raises(LoopFused):
            loop.run_turn(10_000, session)


class TestModelRetry:
    """上游偶发形态错（如 reasoning 耗尽 max_tokens 的 length 截断——
    BAILU 深度测试实测踩坑）重试一次：熔断/重试归 AgentLoop。"""

    def make_flaky_loop(
        self, tmp_path: Path, flaky_factory: Any
    ) -> tuple[Any, AgentLoop, SessionContext]:
        """flaky_factory(content_store) -> ModelPort（与主仓库同 content_store）。"""
        repo = init_repo(tmp_path / "repo")
        app = bootstrap(repo)
        session = new_session(app)
        loop = AgentLoop(
            assemble=app.assemble,
            model_port=flaky_factory(app.content_store),
            dispatcher=ToolDispatcher(app.content_store, {}),
            ews=app.ews,
            query=app.query,
            content_store=app.content_store,
        )
        return app, loop, session

    def test_upstream_glitch_retried_once(self, tmp_path: Path) -> None:
        """第一次 ValueError（length 截断形态）重试一次成功落盘。"""

        class FlakyModelPort:
            def __init__(self, content_store: ContentStore) -> None:
                self._content = content_store
                self.calls = 0

            def invoke(
                self, input_hash: str, session: SessionContext
            ) -> EventDraft:
                self.calls += 1
                if self.calls == 1:
                    msg = "message.content 缺失或为空；finish_reason: 'length'"
                    raise ValueError(msg)
                ref = self._content.put("重试后真实裁决".encode(), "text")
                return EventDraft(
                    event_type="intermediary_judgment",
                    writer_id=session.writer_id,
                    uuid_v7=str(uuid_utils.uuid7()),
                    intent="respond",
                    decision="allow",
                    output_kind="text",
                    input_hash=input_hash,
                    model="stub-model",
                    prompt_version="stub-v0",
                    output_hash=ref.hash,
                )

        app, loop, session = self.make_flaky_loop(tmp_path, FlakyModelPort)
        outcome = loop.run_turn(10_000, session)
        assert outcome.judgment_uuid != ""
        assert len(app.query.events_of_type("intermediary_judgment")) == 1

    def test_retry_exhausted_raises(self, tmp_path: Path) -> None:
        """持续形态错：重试一次耗尽后 ValueError 冒出（不无限重试）。"""

        class AlwaysFailModelPort:
            def __init__(self, content_store: ContentStore) -> None:
                self._content = content_store
                self.calls = 0

            def invoke(
                self, input_hash: str, session: SessionContext
            ) -> EventDraft:
                self.calls += 1
                msg = "message.content 缺失或空；finish_reason: 'length'"
                raise ValueError(msg)

        _app, loop, session = self.make_flaky_loop(tmp_path, AlwaysFailModelPort)
        with pytest.raises(ValueError):
            loop.run_turn(10_000, session)
        assert loop._model_port.calls == 2


class TestWiring:
    def test_loop_takes_real_services(self, tmp_path: Path) -> None:
        """AgentLoop 注入面 = 既有服务（AssembleService/EWS/QueryService/ModelPort）。"""
        app, loop, _session = make_loop(tmp_path, ["wiring"])
        assert isinstance(app.assemble, AssembleService)
        assert isinstance(app.ews, EventWriteService)
        assert isinstance(app.query, QueryService)
        assert isinstance(loop._model_port, ModelPort)
