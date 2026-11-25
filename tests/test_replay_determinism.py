"""重放确定性证人（蓝图 §2 演进：可复现性是底线）。

A/B 两轮重放：同一 EventStore 实例连续两轮、以及同盘两个独立实例，
结果必须逐字段一致（确定性 = 输出可序列化后字节级 diff）。
"""

import json
import shutil
from pathlib import Path

from harness.substrate.event_store import JsonlEventStore
from harness.versioning.replay_service import ReplayResult, ReplayService

CORPUS = Path(__file__).resolve().parent / "golden" / "torn_tail_corpus"


def _setup(tmp_path: Path) -> Path:
    """main = clean 语料；worker-a = torn_tail 语料（不同 writer 互不干扰）。"""
    root = tmp_path / "repo"
    events = root / "events"
    events.mkdir(parents=True)
    shutil.copy(CORPUS / "clean.jsonl", events / "main.jsonl")
    torn = (CORPUS / "torn_tail.jsonl").read_bytes()
    (events / "worker-a.jsonl").write_bytes(torn)
    return root


def _snapshot(result: ReplayResult) -> str:
    """结果序列化（确定性 witness：对可 JSON 化字段做 canonical dump）。"""
    return json.dumps(
        {
            "events": [e.to_json_dict() for e in result.events],
            "duplicates": [d.__dict__ for d in result.duplicates],
            "id_conflicts": [
                {"uuid_v7": c.uuid_v7, "copies": [x.__dict__ for x in c.copies]}
                for c in result.id_conflicts
            ],
            "chain_breaks": [b.__dict__ for b in result.chain_breaks],
            "torn_tails": [t.__dict__ for t in result.torn_tails],
        },
        ensure_ascii=False,
        sort_keys=True,
    )


def test_two_rounds_same_instance_byte_identical(tmp_path: Path) -> None:
    root = _setup(tmp_path)
    service = ReplayService(JsonlEventStore(root))
    assert _snapshot(service.replay()) == _snapshot(service.replay())


def test_two_independent_instances_byte_identical(tmp_path: Path) -> None:
    root = _setup(tmp_path)
    first = _snapshot(ReplayService(JsonlEventStore(root)).replay())
    second = _snapshot(ReplayService(JsonlEventStore(root)).replay())
    assert first == second


def test_snapshot_non_trivial(tmp_path: Path) -> None:
    """证人自检：快照非空、去重/torn finding 确实存在（防恒等空比较）。

    worker-a 分片 = clean 4 行 + 撕裂尾：与 main 完全同内容同 uuid
    → 全局去重后 4 事件 + 4 条 DuplicateFinding + 1 条 torn finding。
    """
    root = _setup(tmp_path)
    result = ReplayService(JsonlEventStore(root)).replay()
    assert len(result.events) == 4
    assert len(result.duplicates) == 4
    assert len(result.torn_tails) == 1
    assert all(d.kept_writer_id == "main" for d in result.duplicates)
    snap = _snapshot(result)
    assert '"main"' in snap and '"worker-a"' in snap
