"""LF-01 证人（loomy-found 一卷）：内容对象唯一写入口（EWS.persist_content）。

架构 7.1 时序承诺：Redactor 扫描**先于**写 message 对象——模型输出（最可能
复述密钥）/ 工具结果（最可能带 token dump）/ 工具指令三类内容字节写前必过
脱敏；调用方不得直连 ContentStore.put（与"唯一事件入口"同手法：不可绕过
的是注入路径——适配器/派发器注入 EventWriteService）。

内容面零白名单豁免（fail-closed）：persist_content 的 source_path=None，
P11 白名单只作用于事件行（分片路径评估），内容对象一律脱敏。
"""

import inspect
import json
from pathlib import Path

import uuid_utils

from harness.bootstrap import bootstrap, init_repo, new_session
from harness.protocol.canonical import JSONValue
from harness.protocol.event import EventDraft
from harness.protocol.refs import ContentRef
from harness.runtime.agent_loop import AgentLoop
from harness.runtime.model_port import ApiModelAdapter, HumanModelAdapter
from harness.runtime.tool_dispatcher import ToolDispatcher
from harness.security.egress_client import EgressResponse
from harness.session import SessionContext

SECRET = "sk-abc123xyz"

RULES: dict[str, JSONValue] = {
    "rules": [{"rule_id": "test-secret", "pattern": "sk-[A-Za-z0-9]+"}]
}

#: 白名单规则：events/* 命中事件行分片路径（P11）——内容面不得豁免
WHITELIST_RULES: dict[str, JSONValue] = {
    "rules": [
        {"rule_id": "test-secret", "pattern": "sk-[A-Za-z0-9]+", "whitelist": ["events/*"]}
    ]
}


def _init(tmp_path: Path, rules: dict[str, JSONValue] = RULES) -> Path:
    repo = init_repo(tmp_path / "repo")
    (repo / "rules" / "secrets.json").write_text(
        json.dumps(rules, ensure_ascii=False), encoding="utf-8"
    )
    return repo


def _ref_text(app: object, hash_value: str) -> str:
    return app.content_store.get(ContentRef(hash=hash_value, kind="text")).decode("utf-8")  # type: ignore[attr-defined]


class TestPersistContent:
    def test_redacts_and_returns_ref(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        ref = app.ews.persist_content(
            f"key {SECRET} here".encode(), "text", session
        )
        stored = _ref_text(app, ref.hash)
        assert "REDACTED<test-secret-" in stored
        assert SECRET not in stored

    def test_content_face_no_whitelist_exemption(self, tmp_path: Path) -> None:
        """P11 白名单只作用于事件行：events/* 命中时事件行不脱敏、内容面仍脱敏。"""
        repo = _init(tmp_path, WHITELIST_RULES)
        app = bootstrap(repo)
        session = new_session(app)
        # 事件行：source_path=events/main.jsonl → 白名单命中 → 原样落盘
        app.ews.append_event_checked(
            EventDraft(
                event_type="unit_opened",
                writer_id=session.writer_id,
                uuid_v7=str(uuid_utils.uuid7()),
                intent=f"note {SECRET}",
                decision="allow",
            ),
            session,
        )
        events = list(app.event_store.read_shard(session.writer_id))
        assert SECRET in events[-1].intent
        # 内容面：source_path=None → 零豁免 → 脱敏
        ref = app.ews.persist_content(SECRET.encode("utf-8"), "text", session)
        assert SECRET not in _ref_text(app, ref.hash)


class _FakeClient:
    """假 EgressProxyClient：返回含密钥的 chat/completions 响应。"""

    def __init__(self, content: str) -> None:
        self.content = content

    def request(self, url: str, payload: JSONValue) -> EgressResponse:
        return EgressResponse(
            status=200,
            body={
                "choices": [
                    {
                        "message": {"role": "assistant", "content": self.content},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"total_tokens": 7},
            },
        )

    def health(self) -> bool:
        return True


class TestModelOutputRedacted:
    def test_api_model_output_redacted(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        # 两事件 + 装配 → 真视图（适配器渲染读经 EWS.read_content）
        app.ews.append_event_checked(
            EventDraft(
                event_type="route_decision",
                writer_id=session.writer_id,
                uuid_v7=str(uuid_utils.uuid7()),
                intent="q1",
                decision="allow",
            ),
            session,
        )
        result = app.assemble.assemble(10_000, session)
        adapter = ApiModelAdapter(
            client=_FakeClient(f"模型复述了密钥 {SECRET}，注意"),
            view_store=app.view_store,
            ews=app.ews,
            api_base_url="https://api.fake.test/openapi/v1",
            model_name="fake-model",
        )
        draft = adapter.invoke(result.input_hash, session)
        stored = _ref_text(app, draft.output_hash or "")
        assert "REDACTED<test-secret-" in stored
        assert SECRET not in stored

    def test_human_model_output_redacted(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        adapter = HumanModelAdapter(app.ews, f"人工纠偏 {SECRET}")
        draft = adapter.invoke("a" * 64, session)
        stored = _ref_text(app, draft.output_hash or "")
        assert SECRET not in stored
        assert "REDACTED<test-secret-" in stored


class TestToolResultRedacted:
    def test_tool_result_redacted(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)

        def leaky_tool(args: dict[str, JSONValue], session: SessionContext) -> str:
            return f"env dump: {SECRET}"

        dispatcher = ToolDispatcher(app.ews, {"leak": leaky_tool})
        call_uuid = str(uuid_utils.uuid7())
        app.ews.append_event_checked(
            EventDraft(
                event_type="tool_call",
                writer_id=session.writer_id,
                uuid_v7=call_uuid,
                intent="tool:leak",
                decision="allow",
                output_kind="tool_call",
                call_id=call_uuid,
                payload={"tool_name": "leak", "arguments": {}},
                input_hash="a" * 64,
                model="fake",
                prompt_version="v0",
                output_hash="b" * 64,
            ),
            session,
        )
        call = next(
            e for e in app.query.ordered_events() if e.uuid_v7 == call_uuid
        )
        draft = dispatcher.dispatch(call, session)
        stored = _ref_text(app, draft.output_hash or "")
        assert "REDACTED<test-secret-" in stored
        assert SECRET not in stored


class _StubModelPort:
    """桩模型端口：输出经 EWS.persist_content（与产品适配器同写路径）。"""

    def __init__(self, ews: object, outputs: list[str]) -> None:
        self._ews = ews
        self._outputs = list(outputs)
        self.calls = 0

    def invoke(self, input_hash: str, session: SessionContext) -> EventDraft:
        text = self._outputs[min(self.calls, len(self._outputs) - 1)]
        self.calls += 1
        ref = self._ews.persist_content(text.encode("utf-8"), "text", session)  # type: ignore[attr-defined]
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


class TestToolInstructionRedacted:
    def test_instruction_object_redacted(self, tmp_path: Path) -> None:
        """工具指令对象（tool_call.output_hash 指向）写前必过脱敏。"""
        repo = _init(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        instruction = json.dumps(
            {"tool": "echo", "args": {"text": SECRET}}, ensure_ascii=False
        )
        loop = AgentLoop(
            assemble=app.assemble,
            model_port=_StubModelPort(app.ews, [instruction, "收束"]),
            dispatcher=ToolDispatcher(app.ews, {"echo": lambda a, s: "ok"}),
            ews=app.ews,
            query=app.query,
            content_store=app.content_store,
        )
        loop.run_turn(10_000, session)
        call = next(
            e for e in app.query.ordered_events() if e.event_type == "tool_call"
        )
        stored = _ref_text(app, call.output_hash or "")
        assert SECRET not in stored
        assert "REDACTED<test-secret-" in stored
        # 结构保持：指令仍可解析为 JSON 工具指令
        parsed = json.loads(stored)
        assert parsed["tool"] == "echo"


class TestInjectionPath:
    def test_adapters_take_ews_not_content_store(self) -> None:
        """注入路径看护：适配器/派发器构造签名收 EWS（内容写不可绕过）。"""
        api_params = inspect.signature(ApiModelAdapter.__init__).parameters
        assert "ews" in api_params
        assert "content_store" not in api_params
        human_params = inspect.signature(HumanModelAdapter.__init__).parameters
        assert "ews" in human_params
        assert "content_store" not in human_params
        dispatcher_params = inspect.signature(ToolDispatcher.__init__).parameters
        assert "ews" in dispatcher_params
        assert "content_store" not in dispatcher_params

    def test_persist_content_signature(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        app = bootstrap(repo)
        params = inspect.signature(app.ews.persist_content).parameters
        assert list(params) == ["data", "kind", "session"]
