"""Clock 协议 + LocalHlc（L1，蓝图 §9：advance() / observe(parent)）。

LocalHlc 统一 `_tick`（advance 与 observe 同一算法，仅 parent 有无之分）：

    wall = max(now, last.wall, parent.wall)          # parent 缺席时不含该项
    三方同 wall → logical = max(last.logical, parent.logical) + 1
    与 last 同 wall → logical = last.logical + 1
    与 parent 同 wall → logical = parent.logical + 1
    都不同（wall 全新）→ logical = 0

保证结果严格大于两个被观察时钟（last 与 parent）；墙钟回拨地板天然成立
（wall 永不低于 last.wall，local 只进不退）。
"""

import time
from collections.abc import Callable
from typing import Protocol

from harness.protocol.hlc import HLC


class Clock(Protocol):
    """时钟协议：HLC 的唯一产生入口。"""

    def advance(self) -> HLC: ...

    def observe(self, parent: HLC) -> HLC: ...


def _default_now_ms() -> int:
    return time.time_ns() // 1_000_000


class LocalHlc:
    """单进程 HLC 时钟（主进程单例，蓝图 §4）。`now_ms` 可注入以便测试回拨场景。"""

    def __init__(self, now_ms: Callable[[], int] | None = None) -> None:
        self._now_ms = now_ms if now_ms is not None else _default_now_ms
        self._last = HLC(0, 0)

    @property
    def last(self) -> HLC:
        return self._last

    def advance(self) -> HLC:
        return self._tick(None)

    def observe(self, parent: HLC) -> HLC:
        return self._tick(parent)

    def _tick(self, parent: HLC | None) -> HLC:
        now = self._now_ms()
        last = self._last
        if parent is None:
            wall = max(now, last.wall_ms)
            if wall == last.wall_ms:
                logical = last.logical + 1
            else:
                logical = 0
        else:
            wall = max(now, last.wall_ms, parent.wall_ms)
            if wall == last.wall_ms and wall == parent.wall_ms:
                logical = max(last.logical, parent.logical) + 1
            elif wall == last.wall_ms:
                logical = last.logical + 1
            elif wall == parent.wall_ms:
                logical = parent.logical + 1
            else:
                logical = 0
        self._last = HLC(wall, logical)
        return self._last
