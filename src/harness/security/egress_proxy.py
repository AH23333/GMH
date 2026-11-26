"""EgressProxy 子进程 + EgressSupervisor（架构 1.3 阶段 0 薄边界；D5）。

- 唯一可触网实体 = 本代理子进程：allowlist 之外一律拒绝（转发前拦截）；
  凭据只在代理进程注入，调用方环境零 API key；
- 形态 = 薄 httpx 转发器（蓝图 §13.2 例外①：mitmproxy 未入 Windows 环境
  实测，退路 ~100 行转发器，已登记）；
- 转发审计：egress.jsonl 逐行 {ts, host, status, bytes, denied}——
  无头（头有凭据）无体（体可能超长）；
- D5：代理死亡由 EgressSupervisor 重启（ensure_running 返回"是否发生了
  重启"）；4001 egress_restarted 事件落盘属调用方——本层不 import
  versioning（红线 security={protocol}）。
- 子进程握手：主进程写 EgressConfig JSON → 子进程绑端口后写 ready_file
  {port, pid} → 主进程轮询就绪；子进程提前退出/超时 = RuntimeError
  （fail-closed，携 stderr 尾部取证）。
- 已知边界（LF-09）：回环代理无调用方鉴权——同用户任意进程可借道注入
  凭据；与威胁模型第三条一致属已知：阶段 1 SandboxPort 落地前，本机
  其他进程视为域外。
"""

import argparse
import fnmatch
import json
import os
import string
import subprocess
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, field_validator

from harness.protocol.canonical import JSONValue
from harness.security.credential_store import FileCredentialStore

#: LF-07：一切 spawn 防黑窗闪（"windowsHide" 纪律的 Python 落地——
#: creationflags=CREATE_NO_WINDOW；POSIX 下常量缺省 0）
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

#: 主进程等待子进程就绪的超时（秒）
START_TIMEOUT_S = 10.0


class CredentialMapping(BaseModel):
    """一条"哪个主机域用哪个服务的哪个头注入"的映射。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    service: str
    header: str
    format: str
    hosts: list[str]

    @field_validator("format")
    @classmethod
    def _format_has_only_key_placeholder(cls, value: str) -> str:
        placeholders = {name for _, name, _, _ in string.Formatter().parse(value) if name}
        if placeholders != {"key"}:
            msg = f"format 占位符必须恰为 {{key}}，当前: {sorted(placeholders)}"
            raise ValueError(msg)
        return value


class EgressConfig(BaseModel):
    """代理子进程配置（主进程序列化为 JSON 传给子进程命令行）。"""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ready_file: str
    credentials_file: str
    allowlist: list[str]
    credentials: list[CredentialMapping] = []
    bind_host: str = "127.0.0.1"
    bind_port: int = 0
    egress_log: str = ""
    upstream_timeout_s: float = 60.0

    @field_validator("bind_port")
    @classmethod
    def _port_range(cls, value: int) -> int:
        if not 0 <= value <= 65535:
            msg = f"bind_port 越界: {value}"
            raise ValueError(msg)
        return value


def _host_matches(host: str, patterns: list[str]) -> bool:
    """主机域匹配：fnmatchcase（Windows fnmatch 大小写折叠 = 跨平台漂移，踩坑 012）。"""
    lowered = host.lower()
    return any(fnmatch.fnmatchcase(lowered, pattern.lower()) for pattern in patterns)


def _build_handler(
    config: EgressConfig, secrets: dict[str, str | None]
) -> type[BaseHTTPRequestHandler]:
    """构造子进程 HTTP handler（闭包捕获配置与凭据快照）。"""

    class _Handler(BaseHTTPRequestHandler):
        server_version = "EgressProxy/0.1"
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send_json(200, {"ok": True})
            else:
                self._send_json(404, {"error": "not-found"})

        def do_POST(self) -> None:
            if self.path != "/forward":
                self._send_json(404, {"error": "not-found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                request = json.loads(self.rfile.read(length)) if length else {}
                url = request["url"]
                payload: JSONValue = request.get("payload")
            except (json.JSONDecodeError, KeyError, UnicodeDecodeError):
                self._send_json(400, {"error": "egress-bad-request"})
                return
            parts = urlsplit(url)
            host = parts.hostname or ""
            if parts.scheme not in ("http", "https"):
                self._deny(host, "scheme-not-allowed")
                return
            if not _host_matches(host, config.allowlist):
                self._deny(host, "host-not-allowlisted")
                return
            headers: dict[str, str] = {}
            for mapping in config.credentials:
                if _host_matches(host, mapping.hosts):
                    secret = secrets.get(mapping.service)
                    if secret is None:
                        self._log_line(host, 503, length, 0)
                        self._send_json(
                            503,
                            {"error": "egress-credential-missing", "service": mapping.service},
                        )
                        return
                    headers[mapping.header] = mapping.format.format(key=secret)
            try:
                response = httpx.post(
                    url, json=payload, headers=headers, timeout=config.upstream_timeout_s
                )
            except httpx.HTTPError as error:
                self._log_line(host, "upstream-error", length, 0)
                self._send_json(502, {"error": "egress-upstream-error", "detail": str(error)})
                return
            body_text = response.text
            try:
                body: JSONValue = json.loads(body_text)
            except json.JSONDecodeError:
                body = body_text
            self._log_line(host, response.status_code, length, len(body_text))
            self._send_json(200, {"status": response.status_code, "body": body})

        def _deny(self, host: str, reason: str) -> None:
            """拒绝路径：不携带任何凭据信息（响应面零泄漏）。"""
            self._log_line(host, "denied", 0, 0, denied=True)
            self._send_json(403, {"error": "egress-denied", "host": host, "reason": reason})

        def _send_json(self, status: int, payload: dict[str, JSONValue]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _log_line(
            self,
            host: str,
            status: int | str,
            req_bytes: int,
            resp_bytes: int,
            denied: bool = False,
        ) -> None:
            if not config.egress_log:
                return
            entry = {
                "ts": time.time(),
                "host": host,
                "status": status,
                "req_bytes": req_bytes,
                "resp_bytes": resp_bytes,
                "denied": denied,
            }
            log_path = Path(config.egress_log)
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with log_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")

        def log_message(self, format: str, *args: object) -> None:
            return None  # 默认 stderr 噪音关闭（审计走 egress_log）

    return _Handler


def serve(config: EgressConfig) -> None:
    """子进程主体：加载凭据 → 绑端口 → 写 ready_file → serve_forever。"""
    store = FileCredentialStore(config.credentials_file)
    secrets: dict[str, str | None] = {
        mapping.service: store.get(mapping.service) for mapping in config.credentials
    }
    handler = _build_handler(config, secrets)
    bind = (config.bind_host, config.bind_port)
    try:
        server = ThreadingHTTPServer(bind, handler)
    except OSError:
        if config.bind_port == 0:
            raise
        server = ThreadingHTTPServer((config.bind_host, 0), handler)
    ready = Path(config.ready_file)
    ready.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"port": server.server_address[1], "pid": os.getpid()})
    tmp = ready.with_name(ready.name + ".tmp")
    tmp.write_text(payload, encoding="utf-8")
    os.replace(tmp, ready)  # 原子落位：父进程轮询只见完整内容（LF-09）
    try:
        server.serve_forever()
    finally:
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    """子进程入口（python -m harness.security.egress_proxy --config <json>）。"""
    parser = argparse.ArgumentParser(
        prog="harness.security.egress_proxy", description="EgressProxy 薄转发器子进程"
    )
    parser.add_argument("--config", required=True, help="EgressConfig JSON 文件路径")
    args = parser.parse_args(argv)
    raw = Path(args.config).read_text(encoding="utf-8")
    config = EgressConfig.model_validate_json(raw)
    serve(config)
    return 0


class EgressSupervisor:
    """主进程侧的代理生命周期管理（拉起/健康检查/重启/停止；D5）。

    重启语义：ensure_running() 存活返回 False；死亡则重启并返回 True——
    调用方据此经 EWS checked 路径落 4001 egress_restarted（本层不落事件，
    红线 security={protocol}，事件写入属 versioning 调用方）。
    """

    def __init__(self, config: EgressConfig, start_timeout_s: float = START_TIMEOUT_S) -> None:
        self._config = config
        self._start_timeout_s = start_timeout_s
        self._process: subprocess.Popen[bytes] | None = None
        self._last_port: int | None = None
        self._config_path: Path | None = None

    @property
    def base_url(self) -> str:
        if self._last_port is None:
            msg = "EgressProxy 尚未启动"
            raise RuntimeError(msg)
        return f"http://{self._config.bind_host}:{self._last_port}"

    @property
    def pid(self) -> int:
        if self._process is None:
            msg = "EgressProxy 尚未启动"
            raise RuntimeError(msg)
        return self._process.pid

    def ensure_running(self) -> bool:
        """存活返回 False；死亡/未启动则（重）启动并返回 True（D5 检测点）。"""
        if self._process is not None and self._process.poll() is None:
            return False
        self.start()
        return True

    def start(self) -> None:
        """拉起子进程并等待就绪（ready_file 握手）；失败 RuntimeError fail-closed。"""
        ready = Path(self._config.ready_file)
        if ready.exists():
            ready.unlink()  # 清陈旧就绪文件，防读到上一次的端口
        port_hint = self._config.bind_port if self._last_port is None else self._last_port
        config = (
            self._config
            if port_hint == self._config.bind_port
            else self._config.model_copy(update={"bind_port": port_hint})
        )
        handle, name = tempfile.mkstemp(prefix="egress-config-", suffix=".json")
        os.close(handle)
        self._config_path = Path(name)
        self._config_path.write_text(config.model_dump_json(), encoding="utf-8")
        stderr_path = ready.parent / "egress-proxy.stderr.log"
        src_root = Path(__import__("harness").__file__).resolve().parents[1]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(src_root) + os.pathsep + env.get("PYTHONPATH", "")
        with stderr_path.open("w", encoding="utf-8") as stderr_handle:
            self._process = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "harness.security.egress_proxy",
                    "--config",
                    str(self._config_path),
                ],
                stdout=subprocess.DEVNULL,
                stderr=stderr_handle,
                env=env,
                creationflags=_CREATE_NO_WINDOW,
            )
        deadline = time.monotonic() + self._start_timeout_s
        while time.monotonic() < deadline:
            if self._process.poll() is not None:
                self._raise_start_failed("代理子进程提前退出")
            if ready.exists():
                try:
                    info = json.loads(ready.read_text(encoding="utf-8"))
                    self._last_port = int(info["port"])
                    return
                except (json.JSONDecodeError, KeyError, OSError, ValueError):
                    pass  # 半截文件：继续轮询
            time.sleep(0.05)
        self._raise_start_failed("等待就绪超时")

    def _wait_exit(self, timeout_s: float = 10.0) -> int | None:
        """等待子进程退出（D5 证人辅助：kill 后确认 poll 观察到死亡）。"""
        if self._process is None:
            return None
        return self._process.wait(timeout=timeout_s)

    def _raise_start_failed(self, reason: str) -> None:
        tail = ""
        stderr_path = Path(self._config.ready_file).parent / "egress-proxy.stderr.log"
        if stderr_path.exists():
            tail = stderr_path.read_text(encoding="utf-8")[-2000:]
        if self._process is not None and self._process.poll() is None:
            self._process.kill()
            self._process.wait(timeout=5)
        msg = f"EgressProxy 启动失败: {reason}\n{tail}"
        raise RuntimeError(msg)

    def stop(self) -> None:
        """停止子进程（幂等）。"""
        process = self._process
        self._process = None
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        if self._config_path is not None:
            self._config_path.unlink(missing_ok=True)
            self._config_path = None


if __name__ == "__main__":
    raise SystemExit(main())
