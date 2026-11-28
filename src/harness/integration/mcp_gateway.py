"""McpGateway：MCP server spawn 网关（L6，LF-09 缓解·批次 E3）。

LF-09 诚实边界：MCP server 的外呼**不受 EgressProxy 强制管控**（其实现自带
网络栈，harness 无法透明拦截）——缓解措施两层：
1. **凭据零携带**（本模块硬保证）：spawn 环境剥离一切凭据形 env 键（deny-list
   子串匹配：KEY/SECRET/TOKEN/PASSWORD/CREDENTIAL，大小写不敏感）——即使
   MCP 外呼失控，无凭据可泄（与"agent 环境零凭据"威胁模型同源）；
2. **代理地址下发**（软引导）：HARNESS_EGRESS_PROXY 环境变量下发 EgressProxy
   地址——支持该约定的 MCP 实现可自行走代理；不支持者外呼仍直连（诚实登记，
   非强制边界）。

凭据真源=仓库外凭据库（CredentialStore），仅 EgressProxy 注入——MCP 环境
构造自父 worker 环境（其本就零凭据）+ 剥离兜底，双保险。
"""

from __future__ import annotations

import subprocess
from collections.abc import Mapping

#: 凭据形 env 键的 deny-list 子串（大小写不敏感；agent 零凭据的兜底闸）
CREDENTIAL_MARKERS: tuple[str, ...] = (
    "KEY", "SECRET", "TOKEN", "PASSWORD", "CREDENTIAL",
)

#: 下发给 MCP 的代理地址环境键（软引导约定；支持者自行走代理）
PROXY_ENV_KEY = "HARNESS_EGRESS_PROXY"
PARENT_ENV_KEY = "HARNESS_MCP_PARENT"


class McpGateway:
    """MCP spawn 网关（E3/LF-09 缓解：凭据零携带 + 代理地址下发）。"""

    def __init__(self, proxy_addr: str) -> None:
        if not proxy_addr:
            msg = "proxy_addr 不得为空（代理地址下发是缓解措施之一，缺省即失效）"
            raise ValueError(msg)
        self._proxy_addr = proxy_addr
        self.stripped_log: list[tuple[str, str]] = []  # (writer_id, env键) 审计

    @staticmethod
    def _is_credential_key(key: str) -> bool:
        upper = key.upper()
        return any(marker in upper for marker in CREDENTIAL_MARKERS)

    def build_spawn_env(
        self, base_env: Mapping[str, str], writer_id: str
    ) -> tuple[dict[str, str], tuple[str, ...]]:
        """构造 MCP spawn 环境：下发代理地址+父 writer 标识+剥离凭据键。

        返回 (env, stripped_keys)——stripped_keys 供审计（剥离即记，不静默）。"""
        env = dict(base_env)
        env[PROXY_ENV_KEY] = self._proxy_addr
        env[PARENT_ENV_KEY] = writer_id
        stripped: list[str] = []
        for key in list(env):
            if key in (PROXY_ENV_KEY, PARENT_ENV_KEY):
                continue
            if self._is_credential_key(key):
                del env[key]
                stripped.append(key)
        self.stripped_log.extend((writer_id, key) for key in stripped)
        return env, tuple(stripped)

    def spawn(self, cmd: list[str], base_env: Mapping[str, str],
              writer_id: str) -> subprocess.Popen:
        """以净化环境 spawn MCP server（零凭据+代理下发；fail-closed：
        空 cmd 即 ValueError）。返回 Popen（调用方管理生命周期）。"""
        if not cmd:
            msg = "MCP spawn cmd 不得为空"
            raise ValueError(msg)
        env, _stripped = self.build_spawn_env(base_env, writer_id)
        return subprocess.Popen(
            cmd,
            env=env,
            stdout=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
