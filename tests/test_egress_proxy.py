"""EgressProxy 薄边界证人（架构 1.3 阶段 0：接真实 API 模型必须同期实现）。

- 唯一可触网实体 = EgressProxy 子进程：allowlist 之外一律拒绝，
  凭据只在代理进程注入（适配器/调用方环境零 API key）；
- 形态 = 薄 httpx 转发器（蓝图 §13.2 例外①：mitmproxy 未入 Windows 环境，
  退路 ~100 行转发器，登记后使用）；
- D5：代理死亡 → EgressSupervisor 重启；supervisor 只报"restarted?"，
  4001 事件落盘属调用方（security 层不 import versioning）；
- 凭据文件在仓库外（同 BAILU_API.local.md 纪律），仓库内零密钥；
- 测试用本地 stub HTTP server 充当"模型 API"——零外网依赖。
"""

import json
import os
import signal
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from pydantic import ValidationError

from harness.security.credential_store import CredentialStore, FileCredentialStore
from harness.security.egress_client import (
    EgressDenied,
    EgressProxyClient,
    EgressResponse,
    EgressUpstreamError,
)
from harness.security.egress_proxy import EgressConfig, EgressSupervisor


class _StubState:
    """stub 服务端共享状态：记录请求 + 可配置响应。"""

    def __init__(self) -> None:
        self.requests: list[dict[str, object]] = []
        self.response_status = 200
        self.response_body: dict[str, object] = {"choices": [{"message": {"content": "hi"}}]}


def _make_stub_handler(state: _StubState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length)) if length else {}
            state.requests.append(
                {
                    "path": self.path,
                    "authorization": self.headers.get("Authorization"),
                    "x_api_key": self.headers.get("X-Api-Key"),
                    "body": body,
                }
            )
            raw = json.dumps(state.response_body).encode("utf-8")
            self.send_response(state.response_status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: object) -> None:
            return None

    return Handler


@pytest.fixture()
def stub_api():
    """本地 stub 模型 API（127.0.0.1 随机端口）。"""
    state = _StubState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_stub_handler(state))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", state
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def proxy(tmp_path: Path):
    """EgressProxy 子进程 + supervisor（allowlist 钉 127.0.0.1，凭据映射 test-api）。"""
    creds_file = tmp_path / "creds.json"
    creds_file.write_text(json.dumps({"test-api": "test-secret-123"}), encoding="utf-8")
    config = EgressConfig(
        ready_file=str(tmp_path / "ready.json"),
        credentials_file=str(creds_file),
        allowlist=["127.0.0.1"],
        credentials=[
            {
                "service": "test-api",
                "header": "Authorization",
                "format": "Bearer {key}",
                "hosts": ["127.0.0.1"],
            }
        ],
        egress_log=str(tmp_path / "egress.jsonl"),
    )
    supervisor = EgressSupervisor(config)
    supervisor.start()
    try:
        yield supervisor, tmp_path
    finally:
        supervisor.stop()


def _client(supervisor: EgressSupervisor) -> EgressProxyClient:
    return EgressProxyClient(supervisor.base_url)


class TestEgressAllowlist:
    def test_unlisted_host_denied_before_forward(self, stub_api, proxy) -> None:
        """allowlist 之外的目标：拒绝且 stub 未被触达（拒绝发生在转发前）。"""
        supervisor, _ = proxy
        _, state = stub_api
        client = _client(supervisor)
        with pytest.raises(EgressDenied) as exc_info:
            client.request("http://evil.invalid/v1/chat", {"ping": 1})
        assert exc_info.value.host == "evil.invalid"
        assert state.requests == []

    def test_non_http_scheme_denied(self, stub_api, proxy) -> None:
        """file:// 等非 http(s) scheme 一律拒绝（fail-closed）。"""
        supervisor, _ = proxy
        client = _client(supervisor)
        with pytest.raises(EgressDenied):
            client.request("file:///etc/passwd", {})

    def test_denial_leaks_no_secret(self, stub_api, proxy) -> None:
        """拒绝响应与异常对象都不携带凭据内容。"""
        supervisor, _ = proxy
        client = _client(supervisor)
        with pytest.raises(EgressDenied) as exc_info:
            client.request("http://evil.invalid/", {})
        assert "test-secret-123" not in str(exc_info.value)


class TestEgressForward:
    def test_credential_injected_on_matching_host(self, stub_api, proxy) -> None:
        """命中映射：Authorization 头 = 'Bearer test-secret-123'（注入只在代理侧）。"""
        supervisor, _ = proxy
        stub_url, state = stub_api
        client = _client(supervisor)
        client.request(stub_url + "/v1/chat", {"model": "stub", "messages": []})
        assert state.requests[0]["authorization"] == "Bearer test-secret-123"

    def test_response_envelope_passthrough(self, stub_api, proxy) -> None:
        """响应信封：status + body 原样回传（模型 JSON 不被代理改写）。"""
        supervisor, _ = proxy
        stub_url, _ = stub_api
        client = _client(supervisor)
        response = client.request(stub_url, {"q": 1})
        assert isinstance(response, EgressResponse)
        assert response.status == 200
        assert response.body == {"choices": [{"message": {"content": "hi"}}]}

    def test_upstream_error_status_passed_through(self, stub_api, proxy) -> None:
        """上游 4xx/5xx 不是代理错误：status 原样回传（协议不特判网络失败）。"""
        supervisor, _ = proxy
        stub_url, state = stub_api
        state.response_status = 429
        client = _client(supervisor)
        response = client.request(stub_url, {"q": 1})
        assert response.status == 429

    def test_upstream_unreachable_raises_upstream_error(self, proxy, tmp_path: Path) -> None:
        """上游不可达（连接失败）：EgressUpstreamError，不是信封 200。"""
        supervisor, _ = proxy
        client = _client(supervisor)
        with pytest.raises(EgressUpstreamError):
            client.request("http://127.0.0.1:1/unreachable", {"q": 1})

    def test_forward_audit_log_written(self, stub_api, proxy) -> None:
        """转发审计：egress.jsonl 落一行（host/status/bytes，无头无体）。"""
        supervisor, tmp_path = proxy
        stub_url, _ = stub_api
        client = _client(supervisor)
        client.request(stub_url, {"q": 1})
        log_path = Path(tmp_path) / "egress.jsonl"
        lines = log_path.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 1
        entry = json.loads(lines[0])
        assert entry["host"] == "127.0.0.1"
        assert entry["status"] == 200
        assert "test-secret-123" not in lines[0]


class TestSupervisorLifecycle:
    def test_healthz_after_start(self, proxy) -> None:
        """子进程拉起后 healthz 可达。"""
        supervisor, _ = proxy
        assert _client(supervisor).health() is True

    def test_restart_on_death_d5(self, proxy) -> None:
        """D5：代理死亡 → ensure_running 重启返回 True；存活时返回 False。"""
        supervisor, _ = proxy
        assert supervisor.ensure_running() is False  # 存活：不重启
        pid = supervisor.pid
        os.kill(pid, signal.SIGKILL if os.name != "nt" else 9)
        supervisor._wait_exit()  # 证人辅助：等待子进程退出被 poll 观察到
        assert supervisor.ensure_running() is True  # 重启
        assert _client(supervisor).health() is True
        assert supervisor.ensure_running() is False

    def test_stop_is_idempotent(self, proxy) -> None:
        """stop 幂等（进程退出 + 再次 stop 不抛）。"""
        supervisor, _ = proxy
        supervisor.stop()
        supervisor.stop()

    def test_start_failure_fails_closed(self, tmp_path: Path) -> None:
        """坏配置（凭据路径是目录，子进程启动即崩）：start 抛 RuntimeError。"""
        config = EgressConfig(
            ready_file=str(tmp_path / "ready.json"),
            credentials_file=str(tmp_path),  # 目录：FileCredentialStore 当场抛
            allowlist=["127.0.0.1"],
            credentials=[
                {
                    "service": "test-api",
                    "header": "Authorization",
                    "format": "Bearer {key}",
                    "hosts": ["127.0.0.1"],
                }
            ],
        )
        supervisor = EgressSupervisor(config)
        with pytest.raises(RuntimeError):
            supervisor.start()
        supervisor.stop()

    def test_bad_format_placeholder_rejected_at_construction(self, tmp_path: Path) -> None:
        """format 占位符必须恰为 {key}：构造即拒（配置错误不落子进程）。"""
        with pytest.raises(ValidationError):
            EgressConfig(
                ready_file=str(tmp_path / "ready.json"),
                credentials_file=str(tmp_path / "creds.json"),
                allowlist=["127.0.0.1"],
                credentials=[
                    {
                        "service": "test-api",
                        "header": "Authorization",
                        "format": "Bearer {wrong_placeholder}",
                        "hosts": ["127.0.0.1"],
                    }
                ],
            )

    def test_config_model_roundtrip(self, tmp_path: Path) -> None:
        """EgressConfig 序列化往返（子进程经 JSON 文件收配置）。"""
        config = EgressConfig(
            ready_file=str(tmp_path / "r.json"),
            credentials_file=str(tmp_path / "c.json"),
            allowlist=["a.test", "*.b.test"],
            credentials=[
                {
                    "service": "svc",
                    "header": "X-Api-Key",
                    "format": "{key}",
                    "hosts": ["a.test"],
                }
            ],
        )
        restored = EgressConfig.model_validate_json(config.model_dump_json())
        assert restored == config


class TestCredentialStore:
    def test_file_store_reads_secrets(self, tmp_path: Path) -> None:
        path = tmp_path / "creds.json"
        path.write_text(json.dumps({"svc-a": "key-a", "svc-b": "key-b"}), encoding="utf-8")
        store: CredentialStore = FileCredentialStore(path)
        assert store.get("svc-a") == "key-a"
        assert store.get("svc-b") == "key-b"

    def test_missing_service_returns_none(self, tmp_path: Path) -> None:
        path = tmp_path / "creds.json"
        path.write_text(json.dumps({"svc-a": "key-a"}), encoding="utf-8")
        store = FileCredentialStore(path)
        assert store.get("nope") is None

    def test_missing_file_empty_store_fail_closed(self, tmp_path: Path) -> None:
        """凭据文件缺失 = 空库（不抛）；命中映射的服务拿不到密钥时代理拒发（fail-closed）。"""
        store = FileCredentialStore(tmp_path / "missing.json")
        assert store.get("anything") is None

    def test_service_without_secret_denies_forward(self, stub_api, tmp_path: Path) -> None:
        """映射命中但凭据缺失：不降级匿名转发——503 fail-closed。"""
        creds_file = tmp_path / "creds.json"
        creds_file.write_text("{}", encoding="utf-8")  # 空凭据库
        config = EgressConfig(
            ready_file=str(tmp_path / "ready.json"),
            credentials_file=str(creds_file),
            allowlist=["127.0.0.1"],
            credentials=[
                {
                    "service": "test-api",
                    "header": "Authorization",
                    "format": "Bearer {key}",
                    "hosts": ["127.0.0.1"],
                }
            ],
        )
        supervisor = EgressSupervisor(config)
        supervisor.start()
        try:
            client = EgressProxyClient(supervisor.base_url)
            with pytest.raises(EgressUpstreamError):
                client.request(stub_api[0], {"q": 1})
        finally:
            supervisor.stop()


class TestModuleEntry:
    def test_module_invocable_help(self) -> None:
        """子进程入口可执行（python -m harness.security.egress_proxy --help）。"""
        src_root = Path(__import__("harness").__file__).resolve().parents[1]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(src_root) + os.pathsep + env.get("PYTHONPATH", "")
        env["PYTHONIOENCODING"] = "utf-8"  # 偏移台账-05：Windows GBK 控制台 × 子进程 UTF-8 输出
        result = subprocess.run(
            [sys.executable, "-m", "harness.security.egress_proxy", "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=30,
        )
        assert result.returncode == 0
        assert "--config" in result.stdout
