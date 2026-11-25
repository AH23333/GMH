"""ModelPort 证人（L5 切片 A：模型端口；蓝图 §8.2 时序 MP 段 + §9 签名）。

- ModelPort 产出**生成型 EventDraft**（非完整事件）：四元 hash 必有
  （input_hash / model / prompt_version / output_hash），hlc/seq/prev_hash
  由 EWS 补齐——蓝图 §9 签名速查写 GeneratedEvent 是落盘后形态，
  端口产出是落盘前 draft（EWS._materialize 对生成型缺四元当场抛，
  四元不齐的 draft 过不了唯一事件入口）；
- output_hash = 模型输出 content 的内容对象 hash（与 tool_result 同构：
  内容寻址引用）；响应信封（全体字节）另记 payload.model_response_hash
  取证（v5.4"output_hash 覆盖输出全体字节"在引用列表架构下落为双 hash）；
- ApiModelAdapter 经 EgressProxyClient（security 薄边界）：凭据零接触，
  fake client 证人覆盖协议形态，真实 API 走 BAILU 深度测试（交接 §4.5）；
- HumanModelAdapter：人工纠偏形（model="human" + prompt_version="manual"）；
- fail-closed：上游不可达透传（熔断归 AgentLoop）、响应形态非法当场抛。
"""

from pathlib import Path
from typing import Any

import pytest

from harness.bootstrap import bootstrap, init_repo, new_session
from harness.protocol.canonical import JSONValue, jcs_sha256_hex
from harness.protocol.event import EventDraft
from harness.protocol.refs import ContentRef
from harness.runtime.model_port import (
    PROMPT_VERSION,
    SYSTEM_PROMPT,
    ApiModelAdapter,
    HumanModelAdapter,
    ModelPort,
)
from harness.security.egress_client import EgressResponse, EgressUpstreamError
from harness.session import SessionContext
from harness.substrate.content_store import FsContentStore
from harness.substrate.view_store import FsViewStore

MODEL_NAME = "fake-model-1"


class _FakeClient:
    """假 EgressProxyClient：捕获请求、返回预置 chat/completions 响应。"""

    def __init__(self, content: str = "模型回复：一切正常") -> None:
        self.requests: list[dict[str, Any]] = []
        self.content = content
        self.response_body: dict[str, JSONValue] = {
            "choices": [
                {
                    "message": {"role": "assistant", "content": content},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"total_tokens": 42},
        }

    def request(self, url: str, payload: JSONValue) -> EgressResponse:
        self.requests.append({"url": url, "payload": payload})
        return EgressResponse(status=200, body=self.response_body)

    def health(self) -> bool:
        return True


class _UpstreamFailClient(_FakeClient):
    """代理可达但上游不可达：request 一律抛 EgressUpstreamError。"""

    def request(self, url: str, payload: JSONValue) -> EgressResponse:
        raise EgressUpstreamError("上游炸了")


class _MalformedClient(_FakeClient):
    """响应 200 但形态非法（无 choices）：解析必须 fail-closed。"""

    def request(self, url: str, payload: JSONValue) -> EgressResponse:
        return EgressResponse(status=200, body={"error": {"message": "no choices"}})


class _HttpErrorClient(_FakeClient):
    """上游可达但报错（4xx/5xx status 原样回传信封）：fail-closed。"""

    def request(self, url: str, payload: JSONValue) -> EgressResponse:
        return EgressResponse(status=500, body={"error": {"message": "server boom"}})


def make_view(tmp_path: Path) -> tuple[Any, str, SessionContext]:
    """真仓库 + 两事件 + 装配 → (app, input_hash, session)。"""
    repo = init_repo(tmp_path / "repo")
    app = bootstrap(repo)
    session = new_session(app)
    for i, intent in enumerate(["q1", "q2"]):
        app.ews.append_event_checked(
            EventDraft(
                event_type="route_decision",
                writer_id="main",
                uuid_v7=f"01936b0a-7c00-7000-8000-{i:012d}",
                intent=intent,
                decision="allow",
            ),
            session,
        )
    result = app.assemble.assemble(10_000, session)
    return app, result.input_hash, session


def make_api_adapter(
    app: Any, client: _FakeClient
) -> ApiModelAdapter:
    return ApiModelAdapter(
        client=client,
        view_store=app.view_store,
        content_store=app.content_store,
        api_base_url="https://api.fake.test/openapi/v1",
        model_name=MODEL_NAME,
    )


def read_output(app: Any, draft: EventDraft) -> str:
    """draft.output_hash → 内容对象读回（text 对象）。"""
    assert draft.output_hash is not None
    ref = ContentRef(hash=draft.output_hash, kind="text")
    return app.content_store.get(ref).decode("utf-8")


class TestApiModelAdapter:
    def test_dereferences_view_into_messages(self, tmp_path: Path) -> None:
        """视图解引用进 messages：refs → 行文本（模型看到渲染行，非引用列表）。"""
        app, input_hash, session = make_view(tmp_path)
        client = _FakeClient()
        adapter = make_api_adapter(app, client)
        adapter.invoke(input_hash, session)
        assert len(client.requests) == 1
        request = client.requests[0]
        assert request["url"].endswith("/chat/completions")
        payload = request["payload"]
        assert payload["model"] == MODEL_NAME
        messages = payload["messages"]
        assert isinstance(messages, list) and len(messages) == 2
        assert messages[0]["role"] == "system"
        assert messages[0]["content"] == SYSTEM_PROMPT
        assert messages[1]["role"] == "user"
        user_text = str(messages[1]["content"])
        assert "route_decision#" in user_text
        assert ": q1 | allow" in user_text
        assert ": q2 | allow" in user_text

    def test_generated_draft_four_hash(self, tmp_path: Path) -> None:
        """生成型 draft 四元齐（缺一 EWS 物化当场抛，唯一入口看护）。"""
        app, input_hash, session = make_view(tmp_path)
        adapter = make_api_adapter(app, _FakeClient())
        draft = adapter.invoke(input_hash, session)
        assert isinstance(draft, EventDraft)
        assert draft.event_type == "intermediary_judgment"
        assert draft.input_hash == input_hash
        assert draft.model == MODEL_NAME
        assert draft.prompt_version == PROMPT_VERSION
        assert draft.output_hash is not None
        assert draft.output_kind == "text"
        assert draft.uuid_v7

    def test_output_content_in_object_store(self, tmp_path: Path) -> None:
        """output_hash = 内容对象 hash：对象可读回且内容=模型输出。"""
        app, input_hash, session = make_view(tmp_path)
        adapter = make_api_adapter(app, _FakeClient(content="独特回复内容 42"))
        draft = adapter.invoke(input_hash, session)
        assert read_output(app, draft) == "独特回复内容 42"

    def test_response_envelope_hash_in_payload(self, tmp_path: Path) -> None:
        """payload.model_response_hash = 响应信封（响应体全体字节）JCS hash。"""
        app, input_hash, session = make_view(tmp_path)
        client = _FakeClient()
        adapter = make_api_adapter(app, client)
        draft = adapter.invoke(input_hash, session)
        assert draft.payload is not None
        assert draft.payload["model_response_hash"] == jcs_sha256_hex(
            client.response_body
        )

    def test_draft_passes_checked_append(self, tmp_path: Path) -> None:
        """draft 经 EWS checked 落盘成功：生成型物化 + 全序可回读。"""
        app, input_hash, session = make_view(tmp_path)
        adapter = make_api_adapter(app, _FakeClient())
        draft = adapter.invoke(input_hash, session)
        app.ews.append_event_checked(draft, session)
        events = app.query.events_of_type("intermediary_judgment")
        assert len(events) == 1
        event = events[0]
        assert event.output_kind == "text"
        assert event.input_hash == input_hash  # type: ignore[attr-defined]
        assert event.model == MODEL_NAME  # type: ignore[attr-defined]

    def test_upstream_error_propagates(self, tmp_path: Path) -> None:
        """上游不可达：异常透传（熔断/重试归 AgentLoop，端口不吞不重试）。"""
        app, input_hash, session = make_view(tmp_path)
        adapter = make_api_adapter(app, _UpstreamFailClient())
        with pytest.raises(EgressUpstreamError):
            adapter.invoke(input_hash, session)

    def test_malformed_response_fails_closed(self, tmp_path: Path) -> None:
        """响应形态非法（无 choices）：ValueError fail-closed，不产半截 draft。"""
        app, input_hash, session = make_view(tmp_path)
        adapter = make_api_adapter(app, _MalformedClient())
        with pytest.raises(ValueError):
            adapter.invoke(input_hash, session)

    def test_upstream_http_error_fails_closed(self, tmp_path: Path) -> None:
        """上游 5xx（信封 status 原样回传）：ValueError fail-closed。"""
        app, input_hash, session = make_view(tmp_path)
        adapter = make_api_adapter(app, _HttpErrorClient())
        with pytest.raises(ValueError):
            adapter.invoke(input_hash, session)

    def test_adapter_satisfies_model_port_protocol(
        self, tmp_path: Path
    ) -> None:
        """两个适配器都是 ModelPort（端口即协议：实现可替换）。"""
        app, _input_hash, _session = make_view(tmp_path)
        api = make_api_adapter(app, _FakeClient())
        human = HumanModelAdapter(
            content_store=app.content_store, text="人工纠偏"
        )
        assert isinstance(api, ModelPort)
        assert isinstance(human, ModelPort)


class TestHumanModelAdapter:
    def make_human(self, app: Any) -> HumanModelAdapter:
        return HumanModelAdapter(
            content_store=app.content_store, text="人工纠偏：改走路线 B"
        )

    def test_manual_form_model_and_prompt_version(self, tmp_path: Path) -> None:
        """人工纠偏形：model="human" + prompt_version="manual"（架构钉死）。"""
        app, input_hash, session = make_view(tmp_path)
        draft = self.make_human(app).invoke(input_hash, session)
        assert draft.model == "human"
        assert draft.prompt_version == "manual"
        assert draft.event_type == "intermediary_judgment"
        assert draft.input_hash == input_hash

    def test_human_content_in_object_store(self, tmp_path: Path) -> None:
        """人工文本同样进对象存储：output_hash 可解引用。"""
        app, input_hash, session = make_view(tmp_path)
        draft = self.make_human(app).invoke(input_hash, session)
        assert read_output(app, draft) == "人工纠偏：改走路线 B"

    def test_human_draft_passes_checked_append(self, tmp_path: Path) -> None:
        app, input_hash, session = make_view(tmp_path)
        draft = self.make_human(app).invoke(input_hash, session)
        app.ews.append_event_checked(draft, session)
        assert len(app.query.events_of_type("intermediary_judgment")) == 1


class TestConstants:
    def test_prompt_version_registered(self) -> None:
        """prompt 版本串钉死（prompt 改动必须换版本，G3/G4 同尺可比）。"""
        assert PROMPT_VERSION == "model-port-v0-2026-11-26"

    def test_system_prompt_nonempty(self) -> None:
        assert SYSTEM_PROMPT.strip() != ""

    def test_adapters_take_real_store_types(self, tmp_path: Path) -> None:
        """适配器依赖注入面 = 既有 L1 store 协议（不新造第二套存储）。"""
        app, _input_hash, _session = make_view(tmp_path)
        assert isinstance(app.content_store, FsContentStore)
        assert isinstance(app.view_store, FsViewStore)
