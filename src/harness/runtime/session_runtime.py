"""SessionRuntime：会话生命周期（L5·批次 G1）。

真源：三次设计图 3-5（拉起前验证旧进程已死·单写进程）+ 四次设计 §2 矩阵
（心跳监测=D1 锁心跳·死亡判定信号源）+ 二次设计 §6.3 D1（会话锁规格）。

职责：
- D1 会话锁：``locks/<writer_id>.lock`` 独占（POSIX flock / Windows msvcrt
  字节区锁，进程退出由 OS 级释放——获锁失败=必有活句柄）；
- 心跳：持锁期间后台线程周期刷新 ``heartbeat_ms``（超时 30s 定稿可配，
  二次 §13 #4）；
- 死亡判定信号源：``is_alive(writer)`` = 锁文件在 ∧ 心跳新鲜
  （DelegateRuntime worker_alive 谓词 / OrphanDetector 2007 条件消费）；
- 强取（takeover）：获锁成功 ∧ OS 级确认旧 PID 已退出 → 覆盖+返回
  takeover 标志（4020 落账归调用方——仅心跳过期不足为凭，长 GC 暂停会
  制造假死，二次 §6.3；心跳过期 ∧ 旧 PID 仍活 → 拒绝，防双写）；
- 运行态不入账：锁/心跳零事件（二次 §6.3）。
"""

import json
import os
import sys
import threading
import time
from pathlib import Path

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl


class SessionBusyError(RuntimeError):
    """writer 会话锁被活进程持有（或假死存疑）——拉起被拒。"""


#: Windows 字节区锁是强制锁（拦读），与内容分区：锁固定偏移 1024，内容在
#: 偏移 0——is_alive 读内容永远不触锁区；POSIX flock 为咨询锁，锁全文件无碍。
_LOCK_OFFSET = 1024


def _try_lock(handle) -> None:
    """对已打开的二进制句柄尝试独占锁；被占抛 OSError。"""
    if sys.platform == "win32":
        handle.seek(_LOCK_OFFSET)
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock(handle) -> None:
    """释放独占锁（位置须与加锁时一致）。"""
    if sys.platform == "win32":
        handle.seek(_LOCK_OFFSET)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _pid_alive(pid: int) -> bool:
    """OS 级进程存活检测（二次 §6.3"OS 级确认旧 PID 已退出"的判定原语）。"""
    if pid <= 0:
        return False
    if sys.platform == "win32":
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        ERROR_ACCESS_DENIED = 5
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            # 权限不足=进程存在；参数无效=进程不存在
            return kernel32.GetLastError() == ERROR_ACCESS_DENIED
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class SessionLock:
    """已获会话锁句柄（上下文管理：退出=停心跳+释放+清文件）。

    正常 release 清除锁文件（不留残留）；崩溃残留的锁文件由下次 acquire
    作 takeover 判定（强取依据），心跳线程为 daemon——进程退出即止。
    """

    __slots__ = ("_handle", "_stop", "_thread", "path", "takeover", "writer_id")

    def __init__(
        self,
        writer_id: str,
        path: Path,
        takeover: bool,
        stop: threading.Event,
        thread: threading.Thread,
        handle,
    ) -> None:
        self.writer_id = writer_id
        self.path = path
        self.takeover = takeover
        self._stop = stop
        self._thread = thread
        self._handle = handle

    def release(self) -> None:
        """停止心跳、释放独占锁、关闭句柄、清除锁文件。幂等。"""
        if self._handle is None:
            return
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=5.0)
        try:
            _unlock(self._handle)
        finally:
            self._handle.close()
            self._handle = None
        try:
            self.path.unlink()
        except OSError:
            pass

    def __enter__(self) -> "SessionLock":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.release()


class SessionRuntime:
    """会话生命周期运行时：D1 锁 + 心跳 + 死亡判定信号源。

    运行态不入账（二次 §6.3）：本类零事件写入；takeover 后的 4020
    （agent_restarted→编排分片）由调用方经 EWS 落账。
    """

    def __init__(
        self,
        root: Path,
        *,
        heartbeat_timeout_ms: int = 30_000,
        pid: int | None = None,
        now_ms=None,
    ) -> None:
        """``root``：仓库根（锁目录=``<root>/locks``）；``now_ms``：时钟注入
        （测试用，默认墙钟毫秒）；``pid``：进程号注入（测试用，默认 os.getpid）。
        """
        self._root = Path(root)
        self._timeout_ms = heartbeat_timeout_ms
        self._interval_ms = max(1, heartbeat_timeout_ms // 3)
        self._pid = os.getpid() if pid is None else pid
        self._now_ms = now_ms if now_ms is not None else (lambda: time.time_ns() // 1_000_000)

    def lock_path(self, writer_id: str) -> Path:
        """D1 锁文件路径（``locks/<writer_id>.lock``，二次 §6.3）。"""
        return self._root / "locks" / f"{writer_id}.lock"

    def is_alive(self, writer_id: str) -> bool:
        """死亡判定信号源：锁文件在 ∧ 心跳新鲜（心跳过期=死）。"""
        try:
            raw = self.lock_path(writer_id).read_bytes()
        except OSError:
            return False
        if not raw.strip():
            return False
        try:
            heartbeat_ms = int(json.loads(raw)["heartbeat_ms"])
        except (KeyError, TypeError, ValueError):
            return False
        return self._now_ms() - heartbeat_ms < self._timeout_ms

    def acquire(self, writer_id: str) -> SessionLock:
        """拉起会话：尝试获锁。

        - 获锁失败 → SessionBusyError（活句柄持有中）；
        - 获锁成功 ∧ 残留旧会话 ∧ OS 级确认旧 PID 已退出 → 强取
          （takeover=True，调用方落 4020）；
        - 获锁成功 ∧ 残留旧会话 ∧ 旧 PID 仍活 → SessionBusyError
          （仅心跳过期不足为凭——长 GC 暂停假死，防双写）。
        """
        path = self.lock_path(writer_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.touch()
        # 句柄由 SessionLock.release 关闭
        handle = open(path, "r+b")
        try:
            _try_lock(handle)
        except OSError:
            handle.close()
            raise SessionBusyError(
                f"writer {writer_id!r} 会话锁被活句柄持有，拉起被拒（D1 单写进程）"
            ) from None
        takeover = self._check_residual(writer_id, handle)
        self._write_state(handle)
        stop = threading.Event()
        thread = threading.Thread(
            target=self._heartbeat_loop,
            args=(handle, stop),
            name=f"session-heartbeat-{writer_id}",
            daemon=True,
        )
        thread.start()
        return SessionLock(writer_id, path, takeover, stop, thread, handle)

    def _check_residual(self, writer_id: str, handle) -> bool:
        """获锁后残留判定：返回是否可强取；旧 PID 仍活时抛 SessionBusyError。"""
        handle.seek(0)
        raw = handle.read()
        if not raw.strip():
            return False
        try:
            residual = json.loads(raw)
            old_pid = int(residual["pid"])
            old_heartbeat_ms = int(residual["heartbeat_ms"])
        except (KeyError, TypeError, ValueError):
            # 半写/坏内容：无主残留——可接管
            return True
        if _pid_alive(old_pid):
            if self._now_ms() - old_heartbeat_ms >= self._timeout_ms:
                raise SessionBusyError(
                    f"writer {writer_id!r} 心跳过期但旧进程 {old_pid} 仍存活——"
                    "疑似长 GC 暂停，不强取（防双写，二次 §6.3）"
                )
            raise SessionBusyError(
                f"writer {writer_id!r} 旧进程 {old_pid} 存活（锁协议违例窗口），拒绝拉起"
            )
        return True

    def _write_state(self, handle) -> None:
        """覆写锁文件内容 {pid, started_ms, heartbeat_ms}（同长覆盖优先，防读方窗口）。"""
        now = self._now_ms()
        state = {"pid": self._pid, "started_ms": now, "heartbeat_ms": now}
        data = json.dumps(state, ensure_ascii=False).encode()
        handle.seek(0)
        old_len = handle.seek(0, os.SEEK_END)
        handle.seek(0)
        handle.write(data)
        if len(data) < old_len:
            handle.truncate(len(data))
        handle.flush()
        os.fsync(handle.fileno())

    def _heartbeat_loop(self, handle, stop: threading.Event) -> None:
        """后台心跳：周期刷新 heartbeat_ms；句柄失效（释放中）静默退出。"""
        while not stop.wait(self._interval_ms / 1000.0):
            try:
                self._write_state(handle)
            except (OSError, ValueError):
                return
