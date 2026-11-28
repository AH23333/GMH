"""GitPort：git 提交端口（L1，架构 §7.4 / 蓝图 §3 git_port.py）。

- `CliGitPort`：subprocess git CLI 薄封装（蓝图 §4：主进程 1 实例，context_repo 路径）；
- commit message 形态：主题行 + 空行 + trailer 块（`Key: value` 每行一条）——
  git 自身按 message 末块识别 trailer（`git interpret-trailers --parse` 语义），
  锚点 `(seq, uuid_v7)` 不从 commit hash 派生（squash merge 不破坏事件可寻址性）；
- fail-closed：非 git 仓库 / git 退出码非零 → RuntimeError（携 stderr 尾部）。
"""

import subprocess
from pathlib import Path
from typing import Protocol

#: LF-07：一切 spawn 防黑窗闪（"windowsHide" 纪律的 Python 落地——
#: creationflags=CREATE_NO_WINDOW；POSIX 下常量缺省 0）
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class GitPort(Protocol):
    """git 提交端口协议（CommitService 依赖注入面）+ worktree 管理（C4/D31）。"""

    def is_git_repo(self) -> bool: ...

    def stage_all(self) -> None: ...

    def commit(self, subject: str, trailers: dict[str, str]) -> str: ...

    def last_trailers(self) -> dict[str, str] | None: ...

    def worktree_add(self, project_repo: Path, worktree_path: Path,
                     *, create_branch: str | None = None) -> None: ...

    def worktree_remove(self, project_repo: Path, worktree_path: Path,
                        *, force: bool = False) -> None: ...


def default_worktree_path(harness_root: Path, writer_id: str) -> Path:
    """D31：worktree 挂载点=`.harness/worktrees/<writer_id>/`（harness 统一根）。

    worker 文件写域=自己的 worktree（file:rw），git 操作归主进程；挂载点在
    `.harness/` 下整体被产品仓/项目树 gitignore（运行态不入任何账）。"""
    return Path(harness_root) / ".harness" / "worktrees" / writer_id


def _run_git(repo: Path, *args: str, stdin_text: str | None = None) -> str:
    """subprocess git（fail-closed：非零退出即 RuntimeError 携 stderr 尾部）。"""
    completed = subprocess.run(
        ["git", "-C", str(repo), *args],
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        creationflags=_CREATE_NO_WINDOW,
    )
    if completed.returncode != 0:
        stderr_tail = completed.stderr.strip()[-400:]
        msg = f"git {' '.join(args)} 失败（exit={completed.returncode}）: {stderr_tail}"
        raise RuntimeError(msg)
    return completed.stdout


class CliGitPort:
    """subprocess git CLI 实现（主进程单例，蓝图 §4 CliGitPort）。"""

    def __init__(self, repo_path: Path) -> None:
        self._repo = Path(repo_path)

    def is_git_repo(self) -> bool:
        completed = subprocess.run(
            ["git", "-C", str(self._repo), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
            creationflags=_CREATE_NO_WINDOW,
        )
        return completed.returncode == 0 and completed.stdout.strip() == "true"

    def ensure_init(self) -> None:
        """git init 幂等（已在 work tree 内则零操作；init_repo 守则写入的 FS 部分）。"""
        if not self.is_git_repo():
            _run_git(self._repo, "init")

    def stage_all(self) -> None:
        _run_git(self._repo, "add", "-A")

    def commit(self, subject: str, trailers: dict[str, str]) -> str:
        """主题 + 空行 + trailer 块 → `git commit --file -`；返回 commit hash。"""
        if not self.is_git_repo():
            msg = f"{self._repo} 不是 git 仓库（先跑 harness init）"
            raise RuntimeError(msg)
        lines = [subject, ""]
        lines.extend(f"{key}: {value}" for key, value in trailers.items())
        message = "\n".join(lines) + "\n"
        self.stage_all()
        _run_git(self._repo, "commit", "--file", "-", stdin_text=message)
        return _run_git(self._repo, "rev-parse", "HEAD").strip()

    # --- worktree 管理（C4/D31：worker 只读 worktree 隔离面）---

    def worktree_add(self, project_repo: Path, worktree_path: Path,
                     *, create_branch: str | None = None) -> None:
        """项目树 worktree 挂载：`git -C <project> worktree add <path> [-b branch]`。

        worker 文件写域=worktree（file:rw）；提交走申请线/R-3 直写——本方法只
        挂载不提交。路径已存在 / 项目树无 commit → RuntimeError（fail-closed）。"""
        args = ["worktree", "add", str(worktree_path)]
        if create_branch is not None:
            args = ["worktree", "add", "-b", create_branch, str(worktree_path)]
        _run_git(Path(project_repo), *args)

    def worktree_remove(self, project_repo: Path, worktree_path: Path,
                        *, force: bool = False) -> None:
        """项目树 worktree 卸载：脏 worktree 需 force（未提交工作不静默丢弃）。"""
        args = ["worktree", "remove", str(worktree_path)]
        if force:
            args.append("--force")
        _run_git(Path(project_repo), *args)

    def last_trailers(self) -> dict[str, str] | None:
        """HEAD commit 的 trailer 块（末段连续 `Key: value` 行）；无 commit → None。"""
        completed = subprocess.run(
            ["git", "-C", str(self._repo), "log", "-1", "--format=%B"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
            creationflags=_CREATE_NO_WINDOW,
        )
        if completed.returncode != 0:
            return None
        trailers: dict[str, str] = {}
        for line in reversed(completed.stdout.strip().splitlines()):
            stripped = line.strip()
            if not stripped:
                break
            key, sep, value = stripped.partition(":")
            if not sep or not key.strip() or not value.startswith(" "):
                break
            trailers[key.strip()] = value.strip()
        return trailers or None
