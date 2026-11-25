"""证人：LocalHlc advance 单调 / observe 因果 / 回拨地板 / 同 wall tie-break。"""

from harness.protocol.hlc import HLC
from harness.substrate.clock import LocalHlc


def test_advance_monotonic_same_wall() -> None:
    clock = LocalHlc(now_ms=lambda: 1000)
    prev = clock.advance()
    assert prev == HLC(1000, 0)
    for expected_logical in range(1, 100):
        cur = clock.advance()
        assert cur == HLC(1000, expected_logical)
        assert cur > prev
        prev = cur


def test_advance_wall_follows_now() -> None:
    times = iter([1000, 1000, 2000, 2000])
    clock = LocalHlc(now_ms=lambda: next(times))
    assert clock.advance() == HLC(1000, 0)
    assert clock.advance() == HLC(1000, 1)
    assert clock.advance() == HLC(2000, 0)
    assert clock.advance() == HLC(2000, 1)


def test_observe_strictly_greater_than_parent() -> None:
    clock = LocalHlc(now_ms=lambda: 1000)
    cur = clock.observe(HLC(5000, 9))
    assert cur > HLC(5000, 9)
    assert cur == HLC(5000, 10)


def test_observe_same_wall_takes_max_logical() -> None:
    clock = LocalHlc(now_ms=lambda: 1000)
    clock.advance()
    clock.advance()  # last = (1000, 1)
    cur = clock.observe(HLC(1000, 7))
    assert cur == HLC(1000, 8)  # max(1, 7) + 1


def test_observe_parent_equal_last_all_sides() -> None:
    clock = LocalHlc(now_ms=lambda: 1000)
    clock.advance()  # last = (1000, 0)
    cur = clock.observe(clock.last)
    assert cur == HLC(1000, 1)


def test_rollback_floor() -> None:
    """墙钟回拨：wall 不低于 last（地板），logical 递增。"""
    times = iter([2000, 1000])
    clock = LocalHlc(now_ms=lambda: next(times))
    assert clock.advance() == HLC(2000, 0)
    assert clock.advance() == HLC(2000, 1)


def test_observe_chain_strictly_increasing() -> None:
    clock = LocalHlc(now_ms=lambda: 1000)
    prev = clock.advance()
    for i in range(1, 50):
        parent = HLC(1000 + i, i)
        cur = clock.observe(parent)
        assert cur > prev
        assert cur > parent
        prev = cur
