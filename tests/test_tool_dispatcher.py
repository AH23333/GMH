"""ToolDispatcher 证人（L5 切片 A：工具派发；蓝图 §8.2 时序 TD 段）。

- dispatch 入参 = 已落盘的 tool_call 事件（call_id=自身 uuid_v7），
  产出 = tool_result 的 EventDraft（**不落盘**：落盘统一归 AgentLoop
  ——唯一事件入口的 chokepoint 与 deny 熔断计数都在那里；
  蓝图 §8.2 时序 TD→EWS 边运行时由 AL 承接，docs 同步时说明）；
- 工具函数签名：Tool(args, session) -> str（结果文本进对象存储，
  output_hash = 结果对象 hash，与模型输出同构——引用列表架构）；
- 工具异常 / 未知工具 → is_error 结果喂回模型（模型自纠），
  不熔断不重试（熔断归 AgentLoop）；
- tool_call 载荷约定（本切片钉死）：payload = {tool_name, arguments}；
  tool_result 载荷：payload = {tool_name, is_error}；
- tool_result 是确定型事件（非生成型）：无四元 hash，但 output_kind
  = "tool_result" + call_id 配对 + output_hash 必有（协议校验证人）。
"""

from pathlib import Path
from typing import Any

import pytest

from harness.bootstrap import bootstrap, init_repo, new_session
from harness.protocol.canonical import JSONValue
from harness.protocol.event import EventDraft
from harness.protocol.refs import ContentRef
from harness.runtime.tool_dispatcher import Tool, ToolDispatcher
from harness.session import SessionContext


def make_repo(tmp_path: Path) -> tuple[Any, SessionContext]:
    repo = init_repo(tmp_path / "repo")
    app = bootstrap(repo)
    session = new_session(app)
    return app, session


def put_tool_call(
    app: Any,
    session: SessionContext,
    tool_name: str,
    arguments: dict[str, JSONValue],
) -> Any:
    """落一个已落盘的 tool_call 事件（生成型，四元齐），返回完整事件。

    经 EWS checked 落盘后从事件流回读（得到 hlc/seq 等补齐字段的完整形态）。
    writer = 会话 writer（PEP writer-mismatch 看护：模型署名走 model 字段，
    不越权署 writer_id）。
    """
    draft = EventDraft(
        event_type="tool_call",
        writer_id=session.writer_id,
        uuid_v7="01936b0a-7c00-7000-8000-00000000000a",
        intent="tool:" + tool_name,
        decision="allow",
        output_kind="tool_call",
        call_id="01936b0a-7c00-7000-8000-00000000000a",
        payload={"tool_name": tool_name, "arguments": arguments},
        input_hash="0" * 64,
        model="fake-model-1",
        prompt_version="model-port-v0-2026-11-26",
        output_hash="1" * 64,
    )
    app.ews.append_event_checked(draft, session)
    events = app.query.events_of_type("tool_call")
    assert len(events) == 1
    return events[0]


def make_dispatcher(app: Any, tools: dict[str, Tool]) -> ToolDispatcher:
    return ToolDispatcher(content_store=app.content_store, tools=tools)


def echo_tool(args: dict[str, JSONValue], session: SessionContext) -> str:
    return "echo: " + str(args.get("text", ""))


def boom_tool(args: dict[str, JSONValue], session: SessionContext) -> str:
    msg = "工具内部炸了"
    raise RuntimeError(msg)


class TestDispatchKnownTool:
    def test_draft_shape(self, tmp_path: Path) -> None:
        """已知工具：tool_result draft 形态（call_id 配对 + output_kind + hash）。"""
        app, session = make_repo(tmp_path)
        call = put_tool_call(app, session, "echo", {"text": "你好"})
        dispatcher = make_dispatcher(app, {"echo": echo_tool})
        draft = dispatcher.dispatch(call, session)
        assert isinstance(draft, EventDraft)
        assert draft.event_type == "tool_result"
        assert draft.output_kind == "tool_result"
        assert draft.call_id == call.uuid_v7
        assert draft.output_hash is not None
        assert draft.payload is not None
        assert draft.payload["tool_name"] == "echo"
        assert draft.payload["is_error"] is False

    def test_result_content_in_object_store(self, tmp_path: Path) -> None:
        """output_hash = 结果对象 hash：可解引用、内容=工具返回文本。"""
        app, session = make_repo(tmp_path)
        call = put_tool_call(app, session, "echo", {"text": "你好"})
        dispatcher = make_dispatcher(app, {"echo": echo_tool})
        draft = dispatcher.dispatch(call, session)
        assert draft.output_hash is not None
        ref = ContentRef(hash=draft.output_hash, kind="text")
        assert app.content_store.get(ref).decode("utf-8") == "echo: 你好"

    def test_args_passed_through(self, tmp_path: Path) -> None:
        """arguments 原样透传给工具函数（捕获证人）。"""
        app, session = make_repo(tmp_path)
        captured: list[dict[str, JSONValue]] = []

        def capture(args: dict[str, JSONValue], session: SessionContext) -> str:
            captured.append(args)
            return "ok"

        call = put_tool_call(
            app, session, "capture", {"text": "参数", "n": 3}
        )
        dispatcher = make_dispatcher(app, {"capture": capture})
        dispatcher.dispatch(call, session)
        assert captured == [{"text": "参数", "n": 3}]

    def test_session_passed_through(self, tmp_path: Path) -> None:
        """session 透传给工具（工具可按 session 定位资源，不另开上下文）。"""
        app, session = make_repo(tmp_path)
        seen: list[str] = []

        def record(args: dict[str, JSONValue], s: SessionContext) -> str:
            seen.append(s.session_id)
            return "ok"

        call = put_tool_call(app, session, "record", {})
        dispatcher = make_dispatcher(app, {"record": record})
        dispatcher.dispatch(call, session)
        assert seen == [session.session_id]

    def test_dispatch_returns_draft_not_persisted(self, tmp_path: Path) -> None:
        """dispatch 不落盘：事件流中尚无 tool_result（落盘归 AgentLoop）。"""
        app, session = make_repo(tmp_path)
        call = put_tool_call(app, session, "echo", {"text": "x"})
        dispatcher = make_dispatcher(app, {"echo": echo_tool})
        dispatcher.dispatch(call, session)
        assert app.query.events_of_type("tool_result") == ()


class TestErrorFeedBack:
    def test_tool_exception_is_error(self, tmp_path: Path) -> None:
        """工具异常 → is_error 结果对象喂回模型（不熔断、不吞栈）。"""
        app, session = make_repo(tmp_path)
        call = put_tool_call(app, session, "boom", {})
        dispatcher = make_dispatcher(app, {"boom": boom_tool})
        draft = dispatcher.dispatch(call, session)
        assert draft.payload is not None
        assert draft.payload["is_error"] is True
        assert draft.output_hash is not None
        ref = ContentRef(hash=draft.output_hash, kind="text")
        result_text = app.content_store.get(ref).decode("utf-8")
        assert "error" in result_text.lower()
        assert "工具内部炸了" in result_text

    def test_unknown_tool_is_error(self, tmp_path: Path) -> None:
        """未知工具名 → is_error 喂回（模型自纠），不抛给调用方。"""
        app, session = make_repo(tmp_path)
        call = put_tool_call(app, session, "no_such_tool", {})
        dispatcher = make_dispatcher(app, {"echo": echo_tool})
        draft = dispatcher.dispatch(call, session)
        assert draft.payload is not None
        assert draft.payload["is_error"] is True
        assert draft.payload["tool_name"] == "no_such_tool"


class TestCheckedAppend:
    def test_result_draft_passes_checked_append(self, tmp_path: Path) -> None:
        """draft 经 EWS checked 落盘成功：tool_result 确定型 + call_id 配对。"""
        app, session = make_repo(tmp_path)
        call = put_tool_call(app, session, "echo", {"text": "链路"})
        dispatcher = make_dispatcher(app, {"echo": echo_tool})
        draft = dispatcher.dispatch(call, session)
        app.ews.append_event_checked(draft, session)
        results = app.query.events_of_type("tool_result")
        assert len(results) == 1
        assert results[0].call_id == call.uuid_v7
        assert results[0].output_kind == "tool_result"

    def test_call_id_pairs_with_tool_call(self, tmp_path: Path) -> None:
        """落盘后 call_id 可回查配对 tool_call（v5.4 配对不变量）。"""
        app, session = make_repo(tmp_path)
        call = put_tool_call(app, session, "echo", {"text": "配对"})
        dispatcher = make_dispatcher(app, {"echo": echo_tool})
        draft = dispatcher.dispatch(call, session)
        app.ews.append_event_checked(draft, session)
        results = app.query.events_of_type("tool_result")
        call_ids = {event.call_id for event in results}
        assert call.uuid_v7 in call_ids


class TestFailClosed:
    def test_payload_shape_rejected(self, tmp_path: Path) -> None:
        """tool_call 载荷缺 tool_name：ValueError fail-closed（载荷约定钉死）。"""
        app, session = make_repo(tmp_path)
        draft = EventDraft(
            event_type="tool_call",
            writer_id=session.writer_id,
            uuid_v7="01936b0a-7c00-7000-8000-00000000000b",
            intent="tool:broken",
            decision="allow",
            output_kind="tool_call",
            call_id="01936b0a-7c00-7000-8000-00000000000b",
            payload={"arguments": {}},  # 缺 tool_name
            input_hash="0" * 64,
            model="fake-model-1",
            prompt_version="model-port-v0-2026-11-26",
            output_hash="1" * 64,
        )
        app.ews.append_event_checked(draft, session)
        call = app.query.events_of_type("tool_call")[0]
        dispatcher = make_dispatcher(app, {"echo": echo_tool})
        with pytest.raises(ValueError):
            dispatcher.dispatch(call, session)
