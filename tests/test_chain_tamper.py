"""链篡改证人（架构 7.3：链校验基于原始存储行；蓝图 §8.5 D7 篡改检出）。

- 改中间行内容 → 后续 prev_hash 全断（报错不中断，报出断裂带）；
- 尾部合法追加（接续链）→ 不误报；
- 错 prev_hash 追加 → 检出 prev_hash 断裂；
- 改尾部行（前行 hash 引用被破坏）→ 前一行视角链断在下一行。
"""

import json
from pathlib import Path

from harness.protocol.canonical import jcs_sha256_hex, loads_strict
from harness.substrate.event_store import JsonlEventStore
from harness.versioning.replay_service import ReplayService

ROOT_KEY = "r"


class Chain:
    def __init__(self, writer_id: str = "main", wall: int = 1_700_000_000_000) -> None:
        self.writer_id = writer_id
        self.wall = wall
        self.prev_dict: dict | None = None
        self.n = 0

    def prev_hash(self) -> str:
        return "0" * 64 if self.prev_dict is None else jcs_sha256_hex(self.prev_dict)

    def line(self, uuid: str) -> str:
        event = {
            "schema_version": 1,
            "event_type": "route_decision",
            "hlc": {"wall_ms": self.wall + self.n, "logical": 0},
            "seq": self.n,
            "writer_id": self.writer_id,
            "uuid_v7": uuid,
            "intent": "tamper-test",
            "decision": "allow",
            "prev_hash": self.prev_hash(),
            "payload": None,
        }
        self.prev_dict = event
        self.n += 1
        return json.dumps(event, ensure_ascii=False)


def write(tmp_path: Path, lines: list[str]) -> JsonlEventStore:
    store = JsonlEventStore(tmp_path)
    shard = tmp_path / "events" / "main.jsonl"
    shard.parent.mkdir(parents=True)
    shard.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    return store


def three_lines() -> list[str]:
    chain = Chain()
    return [chain.line(f"01936b0a-7c00-7000-8000-00000000000{i}") for i in range(3)]


def test_mid_line_tamper_breaks_chain_downstream(tmp_path: Path) -> None:
    """改中间行 payload：下一行 prev_hash 立断（改行本身 seq/hash 仍自洽）。"""
    lines = three_lines()
    raw = loads_strict(lines[1])
    assert isinstance(raw, dict)
    raw["payload"] = {"evil": True}
    lines[1] = json.dumps(raw, ensure_ascii=False)
    store = write(tmp_path, lines)
    result = ReplayService(store).replay()
    breaks = [b for b in result.chain_breaks if b.kind == "prev_hash"]
    assert breaks, "中间行被改后必须检出链断"
    assert breaks[0].seq == 2  # 断在第 2 行的 prev_hash（不再等于被改行的 hash）
    assert len(result.events) == 3  # 断裂不中断重放


def test_legitimate_tail_append_not_flagged(tmp_path: Path) -> None:
    """尾部合法追加（prev_hash 接续 + seq +1）→ 零断裂零 finding。"""
    chain = Chain()
    lines = [chain.line(f"01936b0a-7c00-7000-8000-00000000000{i}") for i in range(2)]
    store = write(tmp_path, lines)
    # 追加前先读一轮，模拟"事后追加再重放"
    assert ReplayService(store).replay().chain_breaks == ()
    shard = tmp_path / "events" / "main.jsonl"
    with shard.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(chain.line("01936b0a-7c00-7000-8000-000000000009") + "\n")
    result = ReplayService(store).replay()
    assert result.chain_breaks == ()
    assert result.torn_tails == ()
    assert result.duplicates == () and result.id_conflicts == ()
    assert len(result.events) == 3


def test_wrong_prev_hash_append_detected(tmp_path: Path) -> None:
    """错 prev_hash 追加：检出 prev_hash 断裂，seq 臂不误报。"""
    chain = Chain()
    lines = [chain.line(f"01936b0a-7c00-7000-8000-00000000000{i}") for i in range(2)]
    rogue = chain.line("01936b0a-7c00-7000-8000-000000000003")
    raw = loads_strict(rogue)
    assert isinstance(raw, dict)
    raw["prev_hash"] = "f" * 64  # 伪 hash
    lines.append(json.dumps(raw, ensure_ascii=False))
    store = write(tmp_path, lines)
    result = ReplayService(store).replay()
    assert [b.kind for b in result.chain_breaks] == ["prev_hash"]
    assert result.chain_breaks[0].seq == 2


def test_tampered_tail_line_detected(tmp_path: Path) -> None:
    """改尾行内容（尾行成为被破坏对象）：其 prev_hash 自洽性仍可断言。"""
    chain = Chain()
    lines = [chain.line(f"01936b0a-7c00-7000-8000-00000000000{i}") for i in range(2)]
    raw = loads_strict(lines[1])
    assert isinstance(raw, dict)
    raw["prev_hash"] = "e" * 64  # 破坏对前行的引用
    lines[1] = json.dumps(raw, ensure_ascii=False)
    store = write(tmp_path, lines)
    result = ReplayService(store).replay()
    assert [b.kind for b in result.chain_breaks] == ["prev_hash"]
    assert result.chain_breaks[0].seq == 1
