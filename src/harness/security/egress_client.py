"""EgressProxyClient（代理侧调用面；worker / ApiModelAdapter 的 HTTP 客户端）。

- 零凭据：注入全在代理进程，本客户端只发 {url, payload}；
- 异常面：EgressDenied（allowlist 拒绝——转发未发生）/ EgressUpstreamError
  （代理不可达、上游连接失败、凭据缺失拒发、信封损坏）；
- 信封：代理 200 + {status, body}——上游 4xx/5xx 不是代理错误，status
  原样回传（协议不特判网络失败，架构 1.3 EgressProxy 域）。
"""

from dataclasses import dataclass

import httpx

from harness.protocol.canonical import JSONValue


@dataclass(frozen=True)
class EgressResponse:
    """上游响应信封：status + 解析后的 body（JSON 优先，退文本）。"""

    status: int
    body: JSONValue


class EgressDenied(Exception):
    """目标不在 allowlist（或 scheme 非法）——转发未发生。"""

    def __init__(self, host: str, reason: str) -> None:
        super().__init__(f"egress denied: {reason} (host={host})")
        self.host = host
        self.reason = reason


class EgressUpstreamError(Exception):
    """代理可达但转发失败（连接失败/凭据缺失/信封损坏）或代理本身不可达。"""


class EgressProxyClient:
    """本地 EgressProxy 的调用面（蓝图 §9：不是新端口，是 EgressProxy 的调用侧）。"""

    def __init__(self, base_url: str, timeout_s: float = 120.0) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout_s = timeout_s

    def health(self) -> bool:
        """healthz 探测（D5 恢复流/装配自检用）。"""
        try:
            response = httpx.get(f"{self._base_url}/healthz", timeout=5.0)
        except httpx.HTTPError:
            return False
        return response.status_code == 200

    def request(self, url: str, payload: JSONValue) -> EgressResponse:
        """经代理转发 POST（json 体）；返回上游响应信封。"""
        try:
            response = httpx.post(
                f"{self._base_url}/forward",
                json={"url": url, "payload": payload},
                timeout=self._timeout_s,
            )
        except httpx.HTTPError as error:
            msg = f"EgressProxy 不可达: {error}"
            raise EgressUpstreamError(msg) from error
        if response.status_code == 403:
            try:
                body = response.json()
            except ValueError:
                body = {}
            raise EgressDenied(
                str(body.get("host", "")), str(body.get("reason", "denied"))
            )
        if response.status_code != 200:
            raise EgressUpstreamError(f"EgressProxy 拒绝/失败: HTTP {response.status_code}")
        try:
            envelope = response.json()
            return EgressResponse(status=int(envelope["status"]), body=envelope["body"])
        except (ValueError, KeyError, TypeError) as error:
            msg = f"EgressProxy 响应信封损坏: {error}"
            raise EgressUpstreamError(msg) from error
