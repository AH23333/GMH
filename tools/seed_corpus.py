"""金样本语料生成器（固定输入 → 输出字节确定；蓝图 §3 tools/seed_corpus.py）。

当前产出：tests/golden/torn_tail_corpus/（D1 torn tail / P6 金样本，蓝图 §7.2 ②）。
后续扩展：G1 重放确定性语料（随机种子 A/B 两轮字节级 diff）。

用法：python tools/seed_corpus.py
纪律：改语料结构 = 同步改 manifest 期望与 test_torn_tail.py 断言。
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from harness.protocol.canonical import GENESIS_PREV_HASH, jcs_sha256_hex  # noqa: E402
from harness.protocol.event import Event, GeneratedEvent  # noqa: E402
from harness.protocol.hlc import HLC  # noqa: E402

WALL = 1764057600000
WRITER = "main"
OUT = ROOT / "tests" / "golden" / "torn_tail_corpus"


def _line(event: Event) -> str:
    return json.dumps(event.to_json_dict(), ensure_ascii=False)


class Chain:
    """确定性事件链构造器：seq / logical / uuid 尾号共用递增计数。"""

    def __init__(self, wall: int = WALL, writer: str = WRITER) -> None:
        self.wall = wall
        self.writer = writer
        self.prev_dict: dict | None = None
        self.n = 0

    def prev_hash(self) -> str:
        if self.prev_dict is None:
            return GENESIS_PREV_HASH
        return jcs_sha256_hex(self.prev_dict)

    def _uuid(self) -> str:
        return f"01936b0a-7c00-7000-8000-{self.n:012d}"

    def line(self, event_type: str, payload: dict | None = None) -> str:
        event = Event(
            event_type=event_type,
            hlc=HLC(self.wall, self.n),
            seq=self.n,
            writer_id=self.writer,
            uuid_v7=self._uuid(),
            intent="golden-corpus",
            decision="allow",
            prev_hash=self.prev_hash(),
            payload=payload,
        )
        self.prev_dict = event.to_json_dict()
        self.n += 1
        return _line(event)

    def tool_call_line(self, payload: dict | None = None) -> str:
        uuid = self._uuid()
        event = GeneratedEvent(
            event_type="tool_call",
            hlc=HLC(self.wall, self.n),
            seq=self.n,
            writer_id=self.writer,
            uuid_v7=uuid,
            intent="golden-corpus",
            decision="allow",
            prev_hash=self.prev_hash(),
            output_kind="tool_call",
            call_id=uuid,
            input_hash="11" * 32,
            model="golden-model",
            prompt_version="seed-v1",
            output_hash="22" * 32,
            payload=payload,
        )
        self.prev_dict = event.to_json_dict()
        self.n += 1
        return _line(event)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    chain = Chain()
    l0 = chain.line("unit_opened", {"unit_id": "golden-001", "budget_tokens": 4096})
    l1 = chain.line("route_decision", {"route": "intermediary"})
    l2 = chain.tool_call_line({"tool": "fs.read"})
    l3 = chain.line("unit_closed", {"unit_id": "golden-001"})
    l4 = chain.line("route_decision", {"route": "post-close"})
    clean = ("\n".join([l0, l1, l2, l3]) + "\n").encode("utf-8")

    # torn_tail：4 完整行 + 第 5 行前 55 字节撕裂（崩溃中途写盘形）
    torn_frag = l4.encode("utf-8")[:55]
    assert b"\n" not in torn_frag

    # torn_high_seq（P6 金样本）：2 完整行 + 撕裂行内含 seq 99 文本
    high = Event(
        event_type="batch_started",
        hlc=HLC(WALL + 999, 0),
        seq=99,
        writer_id=WRITER,
        uuid_v7="01936b0a-7c00-7000-8000-0000000063f1",
        intent="golden-corpus-p6",
        decision="allow",
        prev_hash="33" * 32,
        payload={"batch": "high-seq-torn"},
    )
    high_bytes = _line(high).encode("utf-8")
    seq_pos = high_bytes.index(b'"seq"')
    cut = high_bytes.index(b"99", seq_pos) + 2
    high_frag = high_bytes[:cut]
    assert b"\n" not in high_frag

    # torn_only：仅一行撕裂，无任何完整行
    only_frag = l0.encode("utf-8")[:60]
    assert b"\n" not in only_frag

    files = {
        "clean.jsonl": clean,
        "torn_tail.jsonl": clean + torn_frag,
        "torn_high_seq.jsonl": ("\n".join([l0, l1]) + "\n").encode("utf-8") + high_frag,
        "torn_only.jsonl": only_frag,
    }
    manifest = {
        "clean.jsonl": {"events": 4, "next_seq": 4, "discarded_bytes": 0},
        "torn_tail.jsonl": {
            "events": 4,
            "next_seq": 4,
            "discarded_bytes": len(torn_frag),
        },
        "torn_high_seq.jsonl": {
            "events": 2,
            "next_seq": 2,
            "discarded_bytes": len(high_frag),
        },
        "torn_only.jsonl": {
            "events": 0,
            "next_seq": 0,
            "discarded_bytes": len(only_frag),
        },
    }
    for name, data in files.items():
        (OUT / name).write_bytes(data)
    (OUT / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"OK: 语料写入 {OUT}")
    for name, exp in manifest.items():
        print(f"  {name}: {exp}")


if __name__ == "__main__":
    main()
