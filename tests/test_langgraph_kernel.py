"""langgraph 内核接线证人（L5 切片 B；蓝图 §13.4 纪律 + P17/P18 前置纪律）。

- import 隔离（蓝图 §13.4-3）：`langgraph` 只出现在
  runtime/langgraph_kernel.py（本文件零 langgraph import，用 __name__
  断言保纪律纯度；check_deps 红线脚本双看护）；
- P17：checkpointer 仅回合内缓存（InMemorySaver 可丢弃）——恢复以事件
  日志为准，跨回合续跑属 L5 阶段 B；
- P18：PEP 判定仍在节点内（节点 = AgentLoop 步骤方法，判定经 EWS
  checked 路径先行），LangGraph 只承接控制流外壳；
- 确定性：同输入两仓库各跑一回合，事件类型序列一致。
"""

import re
from pathlib import Path
from typing import Any

import uuid_utils

from harness.bootstrap import bootstrap, init_repo, new_session
from harness.protocol.event import EventDraft
from harness.runtime.agent_loop import AgentLoop
from harness.runtime.langgraph_kernel import (
    LoopState,
    build_graph,
    new_checkpointer,
)
from harness.runtime.tool_dispatcher import ToolDispatcher
from harness.session import SessionContext
from harness.substrate.content_store import ContentStore

SRC = Path(__file__).resolve().parent.parent / "src" / "harness"


class StubModelPort:
    """桩模型端口（与 test_agent_loop 同构；本文件自包含）。"""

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


def make_loop(tmp_path: Path, outputs: list[str]) -> tuple[Any, AgentLoop, SessionContext]:
    repo = init_repo(tmp_path / "repo")
    app = bootstrap(repo)
    session = new_session(app)
    loop = AgentLoop(
        assemble=app.assemble,
        model_port=StubModelPort(app.content_store, outputs),
        dispatcher=ToolDispatcher(app.content_store, {"echo": echo_tool}),
        ews=app.ews,
        query=app.query,
        content_store=app.content_store,
    )
    return app, loop, session


class TestGraphBuild:
    def test_build_graph_returns_compiled_graph(self, tmp_path: Path) -> None:
        """build_graph 产物可 invoke（compiled graph 形态）。"""
        _app, loop, session = make_loop(tmp_path, ["图构建"])
        graph = build_graph(loop, session)
        assert callable(getattr(graph, "invoke", None))

    def test_loop_state_typed_dict_keys(self) -> None:
        """LoopState 键钉死（图状态契约；checkpoint 缓存即本状态，P17）。"""
        assert set(LoopState.__annotations__) == {
            "budget_chars",
            "input_hash",
            "judgment_uuid",
            "tool_rounds",
            "model_name",
            "prompt_version",
            "instruction",
        }


class TestP17Checkpoint:
    def test_new_checkpointer_is_memory_only(self) -> None:
        """P17：checkpointer 仅内存缓存（InMemorySaver，可丢弃非真相源）。"""
        saver = new_checkpointer()
        assert type(saver).__name__ == "InMemorySaver"

    def test_graph_invocation_with_injected_checkpointer(self, tmp_path: Path) -> None:
        """注入 checkpointer 路径可用（checkpoint 是续跑缓存，恢复以日志为准）。"""
        app, loop, session = make_loop(tmp_path, ["注入检查点"])
        graph = build_graph(loop, session, checkpointer=new_checkpointer())
        final = graph.invoke(
            {
                "budget_chars": 10_000,
                "input_hash": "",
                "judgment_uuid": "",
                "tool_rounds": 0,
                "model_name": "",
                "prompt_version": "",
                "instruction": None,
            },
            {"configurable": {"thread_id": session.session_id}},
        )
        assert final["judgment_uuid"] != ""
        assert len(app.query.events_of_type("intermediary_judgment")) == 1


class TestImportIsolation:
    def test_langgraph_import_only_in_kernel(self) -> None:
        """蓝图 §13.4-3：langgraph import 只出现在 runtime/langgraph_kernel.py。"""
        pattern = re.compile(r"^[ \t]*(?:from|import)[ \t]+langgraph", re.MULTILINE)
        offenders = [
            str(path.relative_to(SRC))
            for path in sorted(SRC.rglob("*.py"))
            if pattern.search(path.read_text(encoding="utf-8"))
            and path.name != "langgraph_kernel.py"
        ]
        assert offenders == []


class TestDeterminism:
    def test_two_repos_same_event_type_sequence(self, tmp_path: Path) -> None:
        """确定性：同输入两仓库各跑一回合，事件类型序列一致（可重放前提）。"""
        outputs = ['{"tool": "echo", "args": {"text": "确定性"}}', "收束"]
        seqs = []
        for sub in ("a", "b"):
            app, loop, session = make_loop(tmp_path / sub, outputs)
            loop.run_turn(10_000, session)
            seqs.append(
                [event.event_type for event in app.query.ordered_events()]
            )
        assert seqs[0] == seqs[1]
