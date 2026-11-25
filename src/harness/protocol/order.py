"""重放全序键（L0，构想 3.2 时间字段补丁 3）。

全序键 = `(hlc.wall_ms, hlc.logical, writer_id, seq)`：四元组全序，任意两条事件必然可比较；
`writer_id` 字符串字典序，`seq` 为 per-writer 单调整数。
重放、去重、快照、物化的所有排序都使用这个全序键；`sort_events()` 是唯一排序入口，
全仓禁止裸 `sorted(key=lambda e: e.hlc)`（蓝图 §5）。
"""

from collections.abc import Iterable
from dataclasses import dataclass

from harness.protocol.event import Event


@dataclass(frozen=True, order=True)
class OrderKey:
    wall_ms: int
    logical: int
    writer_id: str
    seq: int

    @classmethod
    def from_event(cls, event: Event) -> "OrderKey":
        return cls(
            wall_ms=event.hlc.wall_ms,
            logical=event.hlc.logical,
            writer_id=event.writer_id,
            seq=event.seq,
        )


def sort_events(events: Iterable[Event]) -> list[Event]:
    """唯一排序入口：按全序键四元组排序。"""
    return sorted(events, key=OrderKey.from_event)
