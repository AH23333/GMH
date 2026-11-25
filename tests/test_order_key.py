"""证人：OrderKey 全序四元组 + sort_events 唯一排序入口（构想 3.2 时间字段补丁 3）。"""

import random

from harness.protocol.event import Event
from harness.protocol.hlc import HLC
from harness.protocol.order import OrderKey, sort_events

ZERO_HASH = "0" * 64


def make_event(wall_ms: int, logical: int, writer_id: str, seq: int) -> Event:
    return Event(
        event_type="route_decision",
        hlc=HLC(wall_ms, logical),
        seq=seq,
        writer_id=writer_id,
        uuid_v7=f"{writer_id}-{seq}",
        intent="test",
        decision="rule-x",
        prev_hash=ZERO_HASH,
    )


def test_order_key_tuple_order() -> None:
    assert OrderKey(1, 0, "a", 5) < OrderKey(1, 1, "a", 0)
    assert OrderKey(1, 1, "a", 9) < OrderKey(2, 0, "a", 0)
    assert OrderKey(1, 1, "a", 9) < OrderKey(1, 1, "b", 0)
    assert OrderKey(1, 1, "a", 1) < OrderKey(1, 1, "a", 2)


def test_from_event_fields() -> None:
    event = make_event(10, 3, "worker-1", 7)
    key = OrderKey.from_event(event)
    assert key == OrderKey(10, 3, "worker-1", 7)


def test_sort_events_total_order() -> None:
    events = [
        make_event(2, 0, "main", 1),
        make_event(1, 5, "worker-2", 3),
        make_event(1, 5, "worker-1", 9),
        make_event(1, 2, "worker-9", 0),
        make_event(1, 5, "worker-1", 2),
    ]
    sorted_events = sort_events(events)
    keys = [OrderKey.from_event(e) for e in sorted_events]
    assert keys == sorted(keys)
    assert [e.uuid_v7 for e in sorted_events] == [
        "worker-9-0",
        "worker-1-2",
        "worker-1-9",
        "worker-2-3",
        "main-1",
    ]


def test_any_two_distinct_events_comparable() -> None:
    rng = random.Random(20261125)
    for _ in range(200):
        a = make_event(rng.randrange(0, 100), rng.randrange(0, 10),
                       rng.choice(["main", "worker-1", "worker-2"]), rng.randrange(0, 50))
        b = make_event(rng.randrange(0, 100), rng.randrange(0, 10),
                       rng.choice(["main", "worker-1", "worker-2"]), rng.randrange(0, 50))
        ka, kb = OrderKey.from_event(a), OrderKey.from_event(b)
        assert (ka < kb) or (kb < ka) or (ka == kb)
        assert (ka < kb) == (kb > ka)


def test_sort_events_deterministic_across_shuffles() -> None:
    rng = random.Random(7)
    events = [
        make_event(rng.randrange(0, 50), rng.randrange(0, 5),
                   rng.choice(["main", "w1", "w2"]), rng.randrange(0, 10))
        for _ in range(40)
    ]
    first = sort_events(events)
    for _ in range(5):
        shuffled = events[:]
        rng.shuffle(shuffled)
        assert sort_events(shuffled) == first
