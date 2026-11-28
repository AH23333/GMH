"""McpGateway 证人（E3/LF-09 缓解）：凭据零携带/代理地址下发/真实 spawn 净化。

凭据真源=仓库外凭据库仅 EgressProxy 注入——MCP 环境=父 worker 环境（本就零
凭据）+剥离兜底双保险；strip 即审计。
"""

import json
import os
import sys
from pathlib import Path

import pytest

from harness.integration.mcp_gateway import (
    PARENT_ENV_KEY,
    PROXY_ENV_KEY,
    McpGateway,
)


def _gateway() -> McpGateway:
    return McpGateway(proxy_addr="127.0.0.1:8901")


def _base_env() -> dict[str, str]:
    return {
        "PATH": "/usr/bin",
        "LANG": "zh_CN.UTF-8",
        "API_KEY": "sk-leak-me",
        "OPENAI_API_KEY": "sk-leak-me-2",
        "AWS_SECRET_ACCESS_KEY": "leak-me-3",
        "GITHUB_TOKEN": "leak-me-4",
        "DB_PASSWORD": "leak-me-5",
        "MY_CREDENTIAL_BLOB": "leak-me-6",
        "api_key": "lowercase-leak",
    }


def test_proxy_addr_injected() -> None:
    env, _ = _gateway().build_spawn_env(_base_env(), "worker-a")
    assert env[PROXY_ENV_KEY] == "127.0.0.1:8901"  # 代理地址下发（软引导）
    assert env[PARENT_ENV_KEY] == "worker-a"  # 父 writer 标识


def test_credential_keys_stripped() -> None:
    env, stripped = _gateway().build_spawn_env(_base_env(), "worker-a")
    for key in ("API_KEY", "OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY",
                "GITHUB_TOKEN", "DB_PASSWORD", "MY_CREDENTIAL_BLOB",
                "api_key"):
        assert key not in env, f"{key} 未剥离（凭据零携带）"
    assert set(stripped) == {
        "API_KEY", "OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN", "DB_PASSWORD", "MY_CREDENTIAL_BLOB", "api_key",
    }  # 剥离即审计（不静默）


def test_non_credential_keys_preserved() -> None:
    env, _ = _gateway().build_spawn_env(_base_env(), "worker-a")
    assert env["PATH"] == "/usr/bin"  # PATH 无凭据子串 → 保留
    assert env["LANG"] == "zh_CN.UTF-8"


def test_stripped_log_accumulates() -> None:
    g = _gateway()
    g.build_spawn_env(_base_env(), "worker-a")
    g.build_spawn_env(_base_env(), "worker-b")
    writers = {w for w, _ in g.stripped_log}
    assert writers == {"worker-a", "worker-b"}  # 剥离审计按 writer 累积


def test_empty_proxy_addr_rejected() -> None:
    with pytest.raises(ValueError, match="proxy_addr"):
        McpGateway(proxy_addr="")


def test_real_spawn_sanitized(tmp_path: Path) -> None:
    """真 spawn 端到端：子进程环境中零凭据+代理地址在案（非仅构造层）。

    探针走文件（spawn 生产语义 stdout=DEVNULL——网关 API 不为测试改形）。"""
    report_path = tmp_path / "env-report.json"
    probe = (
        "import os, json, sys; json.dump({"
        "'has_key': any('KEY' in k.upper() for k in os.environ), "
        "'proxy': os.environ.get('HARNESS_EGRESS_PROXY', ''), "
        "'parent': os.environ.get('HARNESS_MCP_PARENT', '')}, "
        "open(sys.argv[1], 'w', encoding='utf-8'))"
    )
    proc = _gateway().spawn(
        [sys.executable, "-c", probe, str(report_path)], _base_env(), "worker-a"
    )
    proc.wait(timeout=30)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["has_key"] is False  # 子进程环境零凭据
    assert report["proxy"] == "127.0.0.1:8901"
    assert report["parent"] == "worker-a"


def test_spawn_empty_cmd_rejected() -> None:
    with pytest.raises(ValueError, match="cmd 不得为空"):
        _gateway().spawn([], os.environ.copy(), "worker-a")
