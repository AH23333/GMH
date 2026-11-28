"""worktree 管理证人（C4/D31）：挂载点约定/挂载/卸载/脏态 force/失败路径。

真 git 集成（subprocess CLI 同生产路径）：项目树=独立 git 仓（有 commit），
worktree 挂载点=`.harness/worktrees/<writer_id>/`（D31 harness 统一根）。
"""

from pathlib import Path

import pytest

from harness.substrate.git_port import CliGitPort, default_worktree_path


def _make_project(tmp_path: Path) -> Path:
    """带一个 commit 的项目树（worktree add 依赖 HEAD）。"""
    repo = tmp_path / "project"
    repo.mkdir()
    port = CliGitPort(repo)
    port.ensure_init()
    (repo / "src.py").write_text("print('hi')", encoding="utf-8")
    port.commit("init", {})
    return repo


def test_default_worktree_path_convention(tmp_path: Path) -> None:
    """D31：`.harness/worktrees/<writer_id>/`——harness 统一根延伸。"""
    p = default_worktree_path(tmp_path, "worker-7f3a")
    assert p == tmp_path / ".harness" / "worktrees" / "worker-7f3a"


def test_worktree_add_mounts_checked_out_tree(tmp_path: Path) -> None:
    repo = _make_project(tmp_path)
    port = CliGitPort(repo)
    wt = default_worktree_path(tmp_path, "worker-1")
    port.worktree_add(repo, wt)
    assert (wt / ".git").exists()  # worktree 标记文件
    assert (wt / "src.py").read_text(encoding="utf-8") == "print('hi')"


def test_worktree_add_with_branch(tmp_path: Path) -> None:
    repo = _make_project(tmp_path)
    port = CliGitPort(repo)
    wt = default_worktree_path(tmp_path, "worker-2")
    port.worktree_add(repo, wt, create_branch="harness/worker-2")
    completed = __import__("subprocess").run(
        ["git", "-C", str(wt), "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True, text=True, encoding="utf-8", check=True,
    )
    assert completed.stdout.strip() == "harness/worker-2"


def test_worktree_add_twice_fails(tmp_path: Path) -> None:
    repo = _make_project(tmp_path)
    port = CliGitPort(repo)
    wt = default_worktree_path(tmp_path, "worker-3")
    port.worktree_add(repo, wt)
    with pytest.raises(RuntimeError, match="worktree"):
        port.worktree_add(repo, wt)


def test_worktree_add_non_git_fails(tmp_path: Path) -> None:
    """fail-closed：目标不是 git 仓库 → RuntimeError（新版 git 允许空仓挂载，
    故以非 git 目录为失败样本）。"""
    repo = tmp_path / "plain"
    repo.mkdir()
    port = CliGitPort(repo)
    with pytest.raises(RuntimeError):
        port.worktree_add(repo, default_worktree_path(tmp_path, "worker-4"))


def test_worktree_remove_clean(tmp_path: Path) -> None:
    repo = _make_project(tmp_path)
    port = CliGitPort(repo)
    wt = default_worktree_path(tmp_path, "worker-5")
    port.worktree_add(repo, wt)
    port.worktree_remove(repo, wt)
    assert not wt.exists()


def test_worktree_remove_dirty_requires_force(tmp_path: Path) -> None:
    """脏 worktree（未提交修改）不静默丢弃——force 才卸。"""
    repo = _make_project(tmp_path)
    port = CliGitPort(repo)
    wt = default_worktree_path(tmp_path, "worker-6")
    port.worktree_add(repo, wt)
    (wt / "src.py").write_text("dirty", encoding="utf-8")
    with pytest.raises(RuntimeError):
        port.worktree_remove(repo, wt)
    port.worktree_remove(repo, wt, force=True)
    assert not wt.exists()


def test_worktree_remove_nonexistent_fails(tmp_path: Path) -> None:
    repo = _make_project(tmp_path)
    port = CliGitPort(repo)
    with pytest.raises(RuntimeError):
        port.worktree_remove(repo, default_worktree_path(tmp_path, "ghost"))
