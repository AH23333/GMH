"""FsSnapshotStore 证人（F1，R-1）：roundtrip/最新选取/水位判定/恢复校验/
修剪策略/per-writer 隔离/state 不透明。

分片 seq 严格 +1（EventStore 构造保证）——种子用连续 seq，快照 seq 对齐真实行。
"""

import json
from pathlib import Path

import pytest

from harness.protocol.canonical import jcs_sha256_hex
from harness.substrate.event_store import JsonlEventStore
from harness.substrate.snapshot_store import (
    FsSnapshotStore,
    Snapshot,
    should_snapshot,
    verify_snapshot,
)

WRITER = "intermediary"


def _snapshot(seq: int = 2, chain_hash: str = "b" * 64, boundary: bool = False,
              state: str = '{"cursor": 1}', writer_id: str = WRITER) -> Snapshot:
    return Snapshot(writer_id=writer_id, seq=seq, chain_hash=chain_hash,
                    state=state, created_at_ms=1_700_000_000_000,
                    boundary=boundary)


def _store(tmp_path: Path, keep: int = 3) -> FsSnapshotStore:
    return FsSnapshotStore(tmp_path / "repo", keep=keep)


def _seed_shard(tmp_path: Path, seqs: list[int]) -> tuple[JsonlEventStore, dict[int, str]]:
    """真分片（seq 严格 +1）+ 各 seq 的原始行 JCS hash（校验口径 LF-05）。"""
    es = JsonlEventStore(tmp_path / "shard")
    hashes: dict[int, str] = {}
    for i, seq in enumerate(seqs):
        line = json.dumps({
            "schema_version": 1, "event_type": "0001",
            "hlc": {"wall_ms": 1_700_000_000_000 + i, "logical": 0},
            "seq": seq, "writer_id": WRITER, "uuid_v7": f"u-{seq}",
            "intent": f"e{seq}", "decision": None, "prev_hash": "0" * 64,
        }, ensure_ascii=False)
        es.append_shard(WRITER, line)
        hashes[seq] = jcs_sha256_hex(json.loads(line))
    return es, hashes


def test_save_load_roundtrip(tmp_path: Path) -> None:
    store = _store(tmp_path)
    es, hashes = _seed_shard(tmp_path, seqs=[0, 1, 2])
    snap = _snapshot(seq=2, chain_hash=hashes[2])
    store.save(snap)
    loaded = store.load_latest(WRITER, es)
    assert loaded == snap  # state 串逐字节保真


def test_load_latest_picks_max_seq(tmp_path: Path) -> None:
    es, hashes = _seed_shard(tmp_path, seqs=[0, 1, 2])
    store = _store(tmp_path)
    store.save(_snapshot(seq=0, chain_hash=hashes[0], state='{"c": 1}'))
    store.save(_snapshot(seq=2, chain_hash=hashes[2], state='{"c": 2}'))
    loaded = store.load_latest(WRITER, es)
    assert loaded.seq == 2 and loaded.state == '{"c": 2}'


def test_no_snapshot_returns_none(tmp_path: Path) -> None:
    es, _ = _seed_shard(tmp_path, seqs=[0])
    assert _store(tmp_path).load_latest(WRITER, es) is None


def test_verify_passes_on_matching_chain(tmp_path: Path) -> None:
    """§2.3：seq ≤ 末 seq ∧ chain_hash=该 seq 处原始行 JCS hash → 通过。"""
    es, hashes = _seed_shard(tmp_path, seqs=[0, 1])
    snap = _snapshot(seq=1, chain_hash=hashes[1])
    assert verify_snapshot(snap, es) is True


def test_verify_rejects_tampered_hash(tmp_path: Path) -> None:
    """恢复校验失败（链头不符）→ False → load None（4002 丢弃语义，纯重放）。"""
    es, _ = _seed_shard(tmp_path, seqs=[0, 1])
    snap = _snapshot(seq=1, chain_hash="f" * 64)
    assert verify_snapshot(snap, es) is False
    store = _store(tmp_path)
    store.save(snap)
    assert store.load_latest(WRITER, es) is None


def test_verify_rejects_snapshot_ahead_of_shard(tmp_path: Path) -> None:
    """快照 seq 超前分片末 seq（换仓/损坏）→ False。"""
    es, _ = _seed_shard(tmp_path, seqs=[0, 1])
    assert verify_snapshot(_snapshot(seq=99, chain_hash="b" * 64), es) is False


def test_prune_keeps_k_and_boundaries(tmp_path: Path) -> None:
    """修剪：保留最近 K 个非边界 + 全部边界快照（§2.3 保留策略）。"""
    store = _store(tmp_path, keep=2)
    for seq in (1, 2, 3):
        store.save(_snapshot(seq=seq))
    store.save(_snapshot(seq=4, boundary=True))  # 批次边界
    store.save(_snapshot(seq=5))
    remaining = sorted(int(p.stem) for p in
                       store._writer_dir(WRITER).glob("*.snap"))
    assert remaining == [3, 4, 5]  # 最近 2 非边界(3,5) + 边界(4)；1,2 被逐出


def test_should_snapshot_watermark() -> None:
    assert should_snapshot(seq=1000, last_snapshot_seq=0) is True  # 恰 1000
    assert should_snapshot(seq=999, last_snapshot_seq=0) is False
    assert should_snapshot(seq=500, last_snapshot_seq=0, boundary=True) is True  # 边界强制
    assert should_snapshot(seq=1200, last_snapshot_seq=1000) is False  # 距上次仅 200
    assert should_snapshot(seq=2000, last_snapshot_seq=1000) is True  # 跨满间隔
    with pytest.raises(ValueError, match="interval"):
        should_snapshot(seq=10, last_snapshot_seq=0, interval=0)


def test_per_writer_isolation(tmp_path: Path) -> None:
    es, hashes = _seed_shard(tmp_path, seqs=[0, 1])
    store = _store(tmp_path)
    store.save(_snapshot(seq=1, chain_hash=hashes[1]))
    store.save(_snapshot(writer_id="worker-x", seq=1))  # worker-x 无分片——verify 拒
    loaded = store.load_latest(WRITER, es)
    assert loaded.writer_id == WRITER and loaded.seq == 1
    assert store.load_latest("worker-x", es) is None  # worker-x 分片空 → 校验拒


def test_state_is_opaque_json_string(tmp_path: Path) -> None:
    """state=投影状态物化（JSON 串，对本层不透明——快照仓不做语义解读）。"""
    es, hashes = _seed_shard(tmp_path, seqs=[0, 1])
    store = _store(tmp_path)
    state = json.dumps({"role_state": {"w1": "intermediary"}, "cursor": 42})
    store.save(_snapshot(seq=1, chain_hash=hashes[1], state=state))
    loaded = store.load_latest(WRITER, es)
    assert json.loads(loaded.state)["cursor"] == 42


def test_invalid_config_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="keep"):
        FsSnapshotStore(tmp_path, keep=0)
    with pytest.raises(ValueError, match="interval"):
        should_snapshot(seq=10, last_snapshot_seq=0, interval=0)
