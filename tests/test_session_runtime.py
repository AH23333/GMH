"""SessionRuntime 证人（批次 G1）。

真源：二次设计 §6.3 D1（锁文件/独占/心跳过期+OS 级确认才强取/运行态不入账）
+ 三次设计图 3-5（拉起前验证旧进程已死·单写进程）+ 四次设计 §2 矩阵
（心跳监测=D1 锁心跳·死亡判定信号源）。
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from harness.runtime.session_runtime import (
    SessionBusyError,
    SessionRuntime,
)

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"


def _read_lock(rt: SessionRuntime, writer_id: str) -> dict:
    return json.loads(rt.lock_path(writer_id).read_text(encoding="utf-8"))


def _write_residual(
    tmp_path: Path, writer_id: str, pid: int, heartbeat_ms: int, started_ms: int | None = None
) -> None:
    """构造崩溃残留锁文件（acquire 前置状态）。"""
    lock_dir = tmp_path / "locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    (lock_dir / f"{writer_id}.lock").write_text(
        json.dumps(
            {
                "pid": pid,
                "started_ms": heartbeat_ms if started_ms is None else started_ms,
                "heartbeat_ms": heartbeat_ms,
            }
        ),
        encoding="utf-8",
    )


def _dead_pid() -> int:
    """取一个已退出的真实进程 PID（OS 级确认已退出的判定素材）。"""
    with subprocess.Popen([sys.executable, "-c", "pass"]) as proc:
        pid = proc.pid
        assert proc.wait(timeout=30) == 0
    return pid


class TestAcquireRelease:
    def test_acquire_writes_three_key_state(self, tmp_path: Path) -> None:
        rt = SessionRuntime(tmp_path, heartbeat_timeout_ms=30_000)
        lock = rt.acquire("writer-a")
        try:
            state = _read_lock(rt, "writer-a")
            assert state["pid"] == os.getpid()
            assert isinstance(state["started_ms"], int)
            assert isinstance(state["heartbeat_ms"], int)
            assert lock.takeover is False
        finally:
            lock.release()

    def test_double_acquire_rejected_while_held(self, tmp_path: Path) -> None:
        rt = SessionRuntime(tmp_path, heartbeat_timeout_ms=30_000)
        lock = rt.acquire("writer-a")
        try:
            with pytest.raises(SessionBusyError, match="活句柄"):
                rt.acquire("writer-a")
        finally:
            lock.release()

    def test_release_allows_reacquire_and_cleans_file(self, tmp_path: Path) -> None:
        rt = SessionRuntime(tmp_path, heartbeat_timeout_ms=30_000)
        lock = rt.acquire("writer-a")
        lock.release()
        assert not rt.lock_path("writer-a").exists()
        lock2 = rt.acquire("writer-a")
        try:
            assert lock2.takeover is False
        finally:
            lock2.release()

    def test_release_is_idempotent(self, tmp_path: Path) -> None:
        rt = SessionRuntime(tmp_path, heartbeat_timeout_ms=30_000)
        lock = rt.acquire("writer-a")
        lock.release()
        lock.release()

    def test_context_manager_releases_on_exit(self, tmp_path: Path) -> None:
        rt = SessionRuntime(tmp_path, heartbeat_timeout_ms=30_000)
        with rt.acquire("writer-a") as lock:
            assert lock.writer_id == "writer-a"
        assert not rt.lock_path("writer-a").exists()

    def test_writers_are_independent(self, tmp_path: Path) -> None:
        rt = SessionRuntime(tmp_path, heartbeat_timeout_ms=30_000)
        lock_a = rt.acquire("writer-a")
        lock_b = rt.acquire("writer-b")
        try:
            assert rt.is_alive("writer-a")
            assert rt.is_alive("writer-b")
        finally:
            lock_b.release()
            lock_a.release()


class TestTakeover:
    def test_stale_residual_dead_pid_takeover(self, tmp_path: Path) -> None:
        """崩溃残留（心跳过期+OS 确认旧 PID 退出）→ 强取 takeover=True。"""
        rt = SessionRuntime(tmp_path, heartbeat_timeout_ms=30_000)
        _write_residual(tmp_path, "worker-w1", pid=_dead_pid(), heartbeat_ms=1)
        lock = rt.acquire("worker-w1")
        try:
            assert lock.takeover is True
            state = _read_lock(rt, "worker-w1")
            assert state["pid"] == os.getpid()
        finally:
            lock.release()

    def test_fresh_residual_dead_pid_takeover(self, tmp_path: Path) -> None:
        """残留心跳新鲜但 OS 确认旧 PID 已退出（刚崩溃）→ 同样可强取。"""
        rt = SessionRuntime(tmp_path, heartbeat_timeout_ms=30_000)
        _write_residual(
            tmp_path, "worker-w1", pid=_dead_pid(), heartbeat_ms=int(time.time() * 1000)
        )
        lock = rt.acquire("worker-w1")
        try:
            assert lock.takeover is True
        finally:
            lock.release()

    def test_expired_heartbeat_live_pid_rejected(self, tmp_path: Path) -> None:
        """心跳过期但旧进程仍活（长 GC 暂停假死）→ 不强取，防双写。"""
        rt = SessionRuntime(tmp_path, heartbeat_timeout_ms=30_000)
        _write_residual(tmp_path, "worker-w1", pid=os.getpid(), heartbeat_ms=1)
        with pytest.raises(SessionBusyError, match="长 GC 暂停"):
            rt.acquire("worker-w1")

    def test_fresh_residual_live_pid_rejected(self, tmp_path: Path) -> None:
        """残留心跳新鲜且旧进程活（协议违例窗口）→ 拒绝拉起。"""
        rt = SessionRuntime(tmp_path, heartbeat_timeout_ms=30_000)
        _write_residual(
            tmp_path, "worker-w1", pid=os.getpid(), heartbeat_ms=int(time.time() * 1000)
        )
        with pytest.raises(SessionBusyError, match="拒绝拉起"):
            rt.acquire("worker-w1")

    def test_corrupt_residual_takeover(self, tmp_path: Path) -> None:
        """半写/坏内容残留（无主）→ 可接管。"""
        rt = SessionRuntime(tmp_path, heartbeat_timeout_ms=30_000)
        lock_dir = tmp_path / "locks"
        lock_dir.mkdir(parents=True)
        (lock_dir / "worker-w1.lock").write_text('{"pid": "x', encoding="utf-8")
        lock = rt.acquire("worker-w1")
        try:
            assert lock.takeover is True
        finally:
            lock.release()


class TestIsAlive:
    def test_alive_while_held(self, tmp_path: Path) -> None:
        rt = SessionRuntime(tmp_path, heartbeat_timeout_ms=30_000)
        lock = rt.acquire("worker-w1")
        try:
            assert rt.is_alive("worker-w1") is True
        finally:
            lock.release()

    def test_dead_when_no_lock_file(self, tmp_path: Path) -> None:
        rt = SessionRuntime(tmp_path, heartbeat_timeout_ms=30_000)
        assert rt.is_alive("worker-absent") is False

    def test_dead_when_heartbeat_expired(self, tmp_path: Path) -> None:
        clock = {"now": 100_000}
        rt = SessionRuntime(
            tmp_path, heartbeat_timeout_ms=30_000, now_ms=lambda: clock["now"]
        )
        _write_residual(tmp_path, "worker-w1", pid=_dead_pid(), heartbeat_ms=10_000)
        assert rt.is_alive("worker-w1") is False

    def test_alive_when_heartbeat_fresh(self, tmp_path: Path) -> None:
        clock = {"now": 100_000}
        rt = SessionRuntime(
            tmp_path, heartbeat_timeout_ms=30_000, now_ms=lambda: clock["now"]
        )
        _write_residual(tmp_path, "worker-w1", pid=_dead_pid(), heartbeat_ms=90_000)
        assert rt.is_alive("worker-w1") is True


class TestHeartbeat:
    def test_heartbeat_thread_refreshes_state(self, tmp_path: Path) -> None:
        """持锁期间心跳线程周期刷新 heartbeat_ms（真实短周期）。"""
        rt = SessionRuntime(tmp_path, heartbeat_timeout_ms=600)
        lock = rt.acquire("worker-w1")
        try:
            first = _read_lock(rt, "worker-w1")["heartbeat_ms"]
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if _read_lock(rt, "worker-w1")["heartbeat_ms"] > first:
                    return
                time.sleep(0.05)
            pytest.fail("心跳线程未在 5s 内刷新 heartbeat_ms")
        finally:
            lock.release()


class TestProcessBoundary:
    def test_lock_exclusive_across_processes_and_takeover_after_kill(
        self, tmp_path: Path
    ) -> None:
        """跨进程独占：子进程持锁→拒；子进程被杀→残留可强取（单写进程验证）。"""
        script = (
            f"import sys, time; sys.path.insert(0, r'{SRC}'); "
            "from pathlib import Path; "
            "from harness.runtime.session_runtime import SessionRuntime; "
            f"lock = SessionRuntime(Path(r'{tmp_path}'), heartbeat_timeout_ms=30000)"
            ".acquire('worker-proc'); "
            "print('held', flush=True); time.sleep(60)"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        rt = SessionRuntime(tmp_path, heartbeat_timeout_ms=30_000)
        try:
            assert proc.stdout is not None
            assert proc.stdout.readline().strip() == "held"
            assert rt.is_alive("worker-proc") is True
            with pytest.raises(SessionBusyError, match="活句柄"):
                rt.acquire("worker-proc")
        finally:
            proc.kill()
            proc.wait(timeout=30)
        # 子进程死亡：OS 释放锁+文件残留（心跳新鲜+PID 死）→ 主进程强取
        lock = rt.acquire("worker-proc")
        try:
            assert lock.takeover is True
        finally:
            lock.release()


class TestNoLedgerSideEffect:
    def test_acquire_release_writes_zero_events(self, tmp_path: Path) -> None:
        """运行态不入账（二次 §6.3）：锁/心跳零事件，root 下无分片目录。"""
        rt = SessionRuntime(tmp_path, heartbeat_timeout_ms=30_000)
        lock = rt.acquire("worker-w1")
        lock.release()
        assert list(tmp_path.rglob("*")) == [tmp_path / "locks"]
