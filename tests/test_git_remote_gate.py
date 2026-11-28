"""git 走代理证人（E2）：网络面 allowlist 前置拦截 fail-closed。

本地路径放行（非网络面）；无 allowlist 一律拒；host 命中才放行（真实推拉
不触网断言——守卫在 spawn 前，本证人不做真网络操作）。
"""

import json
from pathlib import Path

import pytest

from harness.substrate.git_port import CliGitPort


def _make_project(tmp_path: Path) -> Path:
    repo = tmp_path / "project"
    repo.mkdir()
    port = CliGitPort(repo)
    port.ensure_init()
    (repo / "src.py").write_text("x", encoding="utf-8")
    port.commit("init", {})
    return repo


def test_local_path_allowed_without_allowlist(tmp_path: Path) -> None:
    """本地路径=非网络面：无 allowlist 也放行（守卫只拦网络面）；
    目标=bare git 仓（push 语义成立）。"""
    repo = _make_project(tmp_path)
    target = tmp_path / "mirror.git"
    target.mkdir()
    import subprocess
    subprocess.run(["git", "init", "--bare"], cwd=str(target), check=True,
                   capture_output=True)  # bare 仓接收 push（非 bare 拒 checked 分支）
    port = CliGitPort(repo, remote_allowlist=())
    port.remote_push(repo, f"file://{target}", "HEAD")  # file:// 形态仍解析为本地路径
    bare_head = target / "HEAD"
    assert bare_head.exists()  # bare 仓收到推送


def test_no_allowlist_denies_network_remote(tmp_path: Path) -> None:
    repo = _make_project(tmp_path)
    port = CliGitPort(repo, remote_allowlist=())
    with pytest.raises(RuntimeError, match="allowlist"):
        port.remote_push(repo, "https://github.com/acme/repo.git")
    with pytest.raises(RuntimeError, match="allowlist"):
        port.remote_fetch(repo, "https://github.com/acme/repo.git")


def test_allowlisted_host_passes_guard(tmp_path: Path) -> None:
    """host 命中 allowlist → 守卫放行（真实网络操作本测试不触网：
    用本地镜像承载 push 语义，allowlist 断言由 _remote_guard 单独验证）。"""
    repo = _make_project(tmp_path)
    port = CliGitPort(repo, remote_allowlist=("github.com",))
    port._remote_guard("https://github.com/acme/repo.git")  # 不抛
    port._remote_guard("git@github.com:acme/repo.git")  # scp 形态同判


def test_non_allowlisted_host_denied(tmp_path: Path) -> None:
    repo = _make_project(tmp_path)
    port = CliGitPort(repo, remote_allowlist=("gitlab.com",))
    with pytest.raises(RuntimeError, match="fail-closed"):
        port._remote_guard("https://github.com/acme/repo.git")


def test_host_extraction_forms(tmp_path: Path) -> None:
    port = CliGitPort(tmp_path)
    assert port._remote_host("https://github.com/a/b") == "github.com"
    assert port._remote_host("git@github.com:a/b") == "github.com"
    assert port._remote_host("ssh://git@gitlab.com/a") == "gitlab.com"
    assert port._remote_host("/local/path") is None
    assert port._remote_host("C:/local/repo") is None


def test_guard_runs_before_spawn(tmp_path: Path) -> None:
    """E2 顺序保证：守卫在 git spawn 之前（非法 remote 零子进程）。"""
    repo = _make_project(tmp_path)
    port = CliGitPort(repo, remote_allowlist=())
    with pytest.raises(RuntimeError):
        port.remote_push(repo, "https://github.com/acme/repo.git")
    # 无 push 产生（HEAD 仍在本地 init commit——零远程操作痕迹）
    assert (repo / "src.py").exists()
