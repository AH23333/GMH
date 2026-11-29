"""EventStore 协议 + JsonlEventStore（L1，蓝图 §9；崩溃恢复 D1 / P6 / P7）。

- JSONL 行格式钉死（蓝图 §5）：一行一事件、`ensure_ascii=False`、UTF-8、LF 结尾、
  **存原文**（JCS 只做哈希输入，架构 2 决策表）；
- torn tail（D1）：读时容忍（未闭合尾行丢弃，不动文件）；写前截断
  （append_shard 内部自愈）；显式修复走 `truncate_torn_tail`（L2 落 4007 用）；
- seq 源头（架构 5.1.3）：`next_seq` = 截断后**最后完整行** seq + 1（P6：
  末行 torn 时其 seq 不可信）；空分片 / 新分片 → 0；追加严格 +1，防写序 bug 落盘；
- 分片内 dedup（P7 边界）：同 uuid 追加即拒（3004/3005 的内容区分在 L2，
  审计事件走 append_event_audit 白名单路径）；**跨分片**全局去重属 L2 重放期职责；
- writer 一致性（架构 v5.1.3 H3 的存储侧兜底）：事件行内 writer_id 必须与目标
  分片一致，不符即拒。

无内部缓存：单例、正确性优先；规模触发 SQLite 物化的条件见架构 4 触发条件表。
"""

import os
from collections.abc import Iterator
from pathlib import Path
from typing import Protocol

from harness.protocol.canonical import loads_strict
from harness.protocol.event import Event, parse_event
from harness.protocol.schema import upcast_line
from harness.substrate.writer_registry import (
    WRITER_ID_RE,
    shard_relpath,
    validate_writer_id,
)


class MalformedLineError(ValueError):
    """事件行非法（JSON / 重复键 / schema / 注册表 / 事件校验失败）。"""


class DuplicateUuidError(ValueError):
    """分片内已存在同 uuid（P7 分片内去重；跨分片去重在 L2）。"""


class SeqMismatchError(ValueError):
    """追加事件 seq 不等于 next_seq（严格 +1）。"""


class WriterMismatchError(ValueError):
    """事件行内 writer_id 与目标分片不符（架构 v5.1.3 H3 存储侧兜底）。"""


def parse_stored_line(line: str) -> Event:
    """单行 → Event：L1 存储读写路径与 L2 重放共用的唯一解析入口（防漂移）。

    strict JSON（重复键拒绝）→ 非对象拒 → weak upcast + refuse-newer → 事件校验。
    """
    try:
        raw = loads_strict(line)
    except ValueError as err:
        msg = f"事件行 JSON 非法（含重复键则拒绝）: {err}"
        raise MalformedLineError(msg) from err
    if not isinstance(raw, dict):
        msg = "事件行不是 JSON 对象"
        raise MalformedLineError(msg)
    try:
        raw = upcast_line(raw)  # v1→v2（偏移台账-01/02）：en→编号串、decision str→None
        return parse_event(raw)
    except ValueError as err:  # 含 pydantic ValidationError（ValueError 子类）
        msg = f"事件校验失败: {err}"
        raise MalformedLineError(msg) from err


class EventStore(Protocol):
    """事件存储协议（L1；实现：本地分片 JSONL，架构 5 接口表）。"""

    def next_seq(self, writer_id: str) -> int: ...

    def truncate_torn_tail(self, writer_id: str) -> int: ...

    def truncate_from_line(self, writer_id: str, line_index: int) -> int: ...

    def append_shard(self, writer_id: str, line: str) -> tuple[str, int]: ...

    def iter_lines(self, writer_id: str) -> Iterator[str]: ...

    def read_shard(self, writer_id: str) -> Iterator[Event]: ...

    def writer_ids(self) -> tuple[str, ...]: ...

    def torn_tail_bytes(self, writer_id: str) -> int: ...


class JsonlEventStore:
    """per-writer 分片 JSONL 事件存储（主进程单例，蓝图 §4；依赖仅 repo_root）。"""

    def __init__(self, repo_root: Path) -> None:
        self._root = Path(repo_root)

    def shard_path(self, writer_id: str) -> Path:
        """writer_id → 分片绝对路径（约定 events/<writer_id>.jsonl）。"""
        validate_writer_id(writer_id)
        return self._root / shard_relpath(writer_id)

    # --- 读侧 ---

    def _read_bytes(self, writer_id: str) -> bytes:
        path = self.shard_path(writer_id)
        if not path.exists():
            return b""
        return path.read_bytes()

    def _complete_lines(self, writer_id: str) -> tuple[list[str], int]:
        """(完整行文本列表, 未闭合尾字节数)。torn 尾不解码、不返回。"""
        data = self._read_bytes(writer_id)
        if not data:
            return [], 0
        keep = len(data) if data.endswith(b"\n") else data.rfind(b"\n") + 1
        torn_bytes = len(data) - keep
        if keep == 0:
            return [], torn_bytes
        lines = data[:keep].decode("utf-8").split("\n")[:-1]
        return lines, torn_bytes

    def _parse_line(self, where: str, line: str) -> Event:
        """单行 → Event：统一走 parse_stored_line，补 where 定位前缀。"""
        try:
            return parse_stored_line(line)
        except MalformedLineError as err:
            raise MalformedLineError(f"{where} {err}") from err

    def _scan(self, writer_id: str) -> tuple[list[Event], int]:
        """完整解析全分片：(事件列表, torn 尾字节数)。完整行损坏即抛（fail-closed）。"""
        lines, torn_bytes = self._complete_lines(writer_id)
        events = [
            self._parse_line(f"{writer_id} 分片第 {i} 行", line)
            for i, line in enumerate(lines, start=1)
        ]
        return events, torn_bytes

    def iter_lines(self, writer_id: str) -> Iterator[str]:
        """完整行原文（去重与链校验基于原始存储行，架构 7.3 统一原则）。"""
        lines, _ = self._complete_lines(writer_id)
        return iter(lines)

    def read_shard(self, writer_id: str) -> Iterator[Event]:
        """读时容忍 torn tail：未闭合尾行丢弃；完整行必须可解析。"""
        events, _ = self._scan(writer_id)
        return iter(events)

    def next_seq(self, writer_id: str) -> int:
        """seq 源头：截断后最后完整行 seq + 1（P6）；空/新分片 → 0。"""
        events, _ = self._scan(writer_id)
        return events[-1].seq + 1 if events else 0

    def writer_ids(self) -> tuple[str, ...]:
        """盘上现存分片的 writer_id 清单（确定性序）。

        注册表是每次启动重建的内存件；日志盘上事实优先——重放按本方法枚举，
        不依赖当前注册态（架构 5：注册表管注册，日志管历史）。
        """
        events_dir = self._root / "events"
        if not events_dir.exists():
            return ()
        return tuple(
            sorted(
                path.stem
                for path in events_dir.glob("*.jsonl")
                if WRITER_ID_RE.match(path.stem)
            )
        )

    def torn_tail_bytes(self, writer_id: str) -> int:
        """未闭合尾字节数（读时不动文件；D1 检测点，重放报告用）。"""
        _, torn_bytes = self._complete_lines(writer_id)
        return torn_bytes

    # --- 写侧 ---

    def truncate_torn_tail(self, writer_id: str) -> int:
        """写侧修复（D1）：截掉未闭合尾行，返回丢弃字节数；幂等。"""
        path = self.shard_path(writer_id)
        if not path.exists():
            return 0
        data = path.read_bytes()
        if not data or data.endswith(b"\n"):
            return 0
        keep = data.rfind(b"\n") + 1
        with path.open("r+b") as f:
            f.truncate(keep)
            f.flush()
            os.fsync(f.fileno())
        return len(data) - keep

    def truncate_from_line(self, writer_id: str, line_index: int) -> int:
        """写侧修复（丙-2 中段损坏重建）：截掉第 line_index 行（0 基）起的
        全部内容（含其后的撕裂尾字节），返回弃置字节数；越界/空分片零动作。"""
        path = self.shard_path(writer_id)
        if line_index < 0 or not path.exists():
            return 0
        data = path.read_bytes()
        if not data:
            return 0
        keep = len(data) if data.endswith(b"\n") else data.rfind(b"\n") + 1
        if keep == 0:
            return 0
        lines = data[:keep].split(b"\n")[:-1]
        if line_index >= len(lines):
            return 0
        offset = sum(len(line) + 1 for line in lines[:line_index])
        with path.open("r+b") as f:
            f.truncate(offset)
            f.flush()
            os.fsync(f.fileno())
        return len(data) - offset

    def append_shard(self, writer_id: str, line: str) -> tuple[str, int]:
        """追加事件行（唯一写路径）：校验 → 分片内去重 → seq 严格 +1 →
        写前截断（D1 自愈）→ 追加 + flush/fsync。返回 (uuid_v7, seq)。
        """
        validate_writer_id(writer_id)
        if not line or line.isspace():
            msg = "事件行不得为空"
            raise MalformedLineError(msg)
        if "\n" in line or "\r" in line:
            msg = "事件行不得内嵌换行（一行一事件，蓝图 §5 JSONL 行格式钉死）"
            raise MalformedLineError(msg)
        event = self._parse_line(f"{writer_id} 分片追加行", line)
        if event.writer_id != writer_id:
            msg = (
                f"事件行内 writer_id={event.writer_id!r} 与目标分片 "
                f"{writer_id!r} 不符（writer-mismatch 存储侧兜底）"
            )
            raise WriterMismatchError(msg)
        existing, torn_bytes = self._scan(writer_id)
        for e in existing:
            if e.uuid_v7 == event.uuid_v7:
                msg = f"分片内已存在 uuid {event.uuid_v7}（P7 分片内去重）"
                raise DuplicateUuidError(msg)
        expected = existing[-1].seq + 1 if existing else 0
        if event.seq != expected:
            msg = f"seq 必须为 {expected}（严格 +1），得到 {event.seq}"
            raise SeqMismatchError(msg)
        if torn_bytes:
            self.truncate_torn_tail(writer_id)
        path = self.shard_path(writer_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("ab") as f:
            f.write(line.encode("utf-8") + b"\n")
            f.flush()
            os.fsync(f.fileno())
        return event.uuid_v7, event.seq
