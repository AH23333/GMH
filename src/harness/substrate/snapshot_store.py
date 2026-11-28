"""SnapshotStore 协议 + FsSnapshotStore（L1，R-1 升必须·批次 F1；二次 §2.3 全契约）。

- 快照=`{writer_id, seq, chain_hash(该 seq 处链头), state(投影状态物化),
  created_at_ms, boundary}`——语义=「seq 之前（含）的事件已物化进 state」；
- **职能分界**：trailer=耐久锚点（记到哪了）、快照=状态物化（算到哪了）
  ——互补而非重叠（快照是派生物不入账，gitignore，D6 追界）；
- 恢复校验（§2.3）：快照.seq ≤ 分片末 seq ∧ 快照.chain_hash=该 seq 处原始行
  JCS hash——不满足即丢弃纯重放（4002，编排账；LF-05：链校验用原始行，
  快照校验同口径）；
- 水位策略：每 N 事件（默认 1000 可配）或每批次边界落一个；保留最近 K 个
  （默认 3）+全部批次边界快照；
- 落盘形态：`snapshots/<writer_id>/<seq>.snap`（JSON；派生物不入账）。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from harness.protocol.canonical import jcs_sha256_hex, loads_strict
from harness.substrate.event_store import EventStore

import json


@dataclass(frozen=True)
class Snapshot:
    """快照值对象（state=投影状态物化，对本层不透明）。"""

    writer_id: str
    seq: int
    chain_hash: str
    state: str  # 投影状态 JSON 串（物化形态由上层投影组件定义）
    created_at_ms: int
    boundary: bool = False


class SnapshotStore(Protocol):
    """快照存储协议（R-1：回溯交互基线——纯重放延迟不可用）。"""

    def save(self, snapshot: Snapshot) -> None: ...

    def load_latest(self, writer_id: str,
                    event_store: EventStore) -> Snapshot | None: ...


def should_snapshot(seq: int, last_snapshot_seq: int, *, interval: int = 1000,
                    boundary: bool = False) -> bool:
    """水位判定：每 interval 事件或批次边界强制（§2.3 水位策略）。"""
    if boundary:
        return True
    if interval < 1:
        msg = "interval 必须 ≥1"
        raise ValueError(msg)
    return seq - last_snapshot_seq >= interval


def verify_snapshot(snapshot: Snapshot, event_store: EventStore) -> bool:
    """§2.3 恢复校验：快照.seq ≤ 分片末 seq ∧ chain_hash=该 seq 处原始行
    JCS hash（LF-05 同口径）。不满足 → False（调用方落 4002 丢弃纯重放）。"""
    last_seq = -1
    matched_hash: str | None = None
    for line in event_store.iter_lines(snapshot.writer_id):
        raw = loads_strict(line)
        last_seq = int(raw["seq"])
        if last_seq == snapshot.seq:
            matched_hash = jcs_sha256_hex(raw)
    if snapshot.seq > last_seq:
        return False  # 快照超前于分片（损坏/换仓）
    if matched_hash is None:
        return False
    return matched_hash == snapshot.chain_hash


class FsSnapshotStore:
    """文件系统快照仓（派生物·不入账；`snapshots/<writer_id>/<seq>.snap`）。"""

    def __init__(self, repo_root: Path, *, keep: int = 3) -> None:
        if keep < 1:
            msg = "keep 必须 ≥1"
            raise ValueError(msg)
        self._root = Path(repo_root)
        self._keep = keep

    def _writer_dir(self, writer_id: str) -> Path:
        return self._root / "snapshots" / writer_id

    def save(self, snapshot: Snapshot) -> None:
        """落快照（幂等按 seq 覆盖）+ 水位修剪（保留最近 K 个非边界 + 全部边界）。"""
        d = self._writer_dir(snapshot.writer_id)
        d.mkdir(parents=True, exist_ok=True)
        path = d / f"{snapshot.seq}.snap"
        path.write_text(json.dumps({
            "writer_id": snapshot.writer_id,
            "seq": snapshot.seq,
            "chain_hash": snapshot.chain_hash,
            "state": snapshot.state,
            "created_at_ms": snapshot.created_at_ms,
            "boundary": snapshot.boundary,
        }, ensure_ascii=False), encoding="utf-8")
        self._prune(snapshot.writer_id)

    def _prune(self, writer_id: str) -> None:
        snaps = sorted(self._writer_dir(writer_id).glob("*.snap"),
                       key=lambda p: int(p.stem))
        boundary = [p for p in snaps if json.loads(
            p.read_text(encoding="utf-8")).get("boundary")]
        non_boundary = [p for p in snaps if p not in boundary]
        survivors = set(boundary) | set(non_boundary[-self._keep:])
        for p in snaps:
            if p not in survivors:
                p.unlink()

    def load_latest(self, writer_id: str, event_store: EventStore) -> Snapshot | None:
        """最新快照 + §2.3 恢复校验；校验失败/无快照 → None（纯重放，4002 语义）。"""
        d = self._writer_dir(writer_id)
        snaps = sorted(d.glob("*.snap"), key=lambda p: int(p.stem))
        if not snaps:
            return None
        path = snaps[-1]
        data = json.loads(path.read_text(encoding="utf-8"))
        snapshot = Snapshot(
            writer_id=data["writer_id"], seq=data["seq"],
            chain_hash=data["chain_hash"], state=data["state"],
            created_at_ms=data["created_at_ms"],
            boundary=data.get("boundary", False),
        )
        if not verify_snapshot(snapshot, event_store):
            return None  # 丢弃语义（调用方落 4002）
        return snapshot

