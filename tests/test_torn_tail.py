"""D1 / P6 金样本证人（蓝图 §7.2 ②：金样本语料驱动，不调实现公式）。

语料由 tools/seed_corpus.py 确定性生成入库（tests/golden/torn_tail_corpus/），
本证人只消费静态语料文件与 manifest 期望——语料损坏当场红，不现场重算。
"""

import json
import shutil
from pathlib import Path

import pytest

from harness.protocol.canonical import jcs_sha256_hex
from harness.protocol.event import Event
from harness.protocol.hlc import HLC
from harness.substrate.event_store import JsonlEventStore

CORPUS = Path(__file__).resolve().parent / "golden" / "torn_tail_corpus"
WRITER = "main"
MANIFEST: dict = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))


def _prepare(tmp_path: Path, case: str) -> tuple[JsonlEventStore, Path]:
    store = JsonlEventStore(tmp_path)
    shard = tmp_path / "events" / f"{WRITER}.jsonl"
    shard.parent.mkdir(parents=True)
    shutil.copy(CORPUS / case, shard)
    return store, shard


@pytest.mark.parametrize("case", sorted(MANIFEST))
def test_corpus_expectations(tmp_path: Path, case: str) -> None:
    exp = MANIFEST[case]
    raw = (CORPUS / case).read_bytes()
    if exp["discarded_bytes"]:
        assert not raw.endswith(b"\n"), "撕裂样本不以 LF 结尾（语料自检）"
    else:
        assert raw.endswith(b"\n"), "完好样本必须以 LF 结尾（语料自检）"
    store, shard = _prepare(tmp_path, case)

    # 读时容忍：完整行全数可读，torn 尾不计
    events = list(store.read_shard(WRITER))
    assert len(events) == exp["events"]
    # P6：seq 只从截断后最后完整行派生
    assert store.next_seq(WRITER) == exp["next_seq"]
    # 读容忍不动文件（读容忍 ≠ 截断）
    assert shard.read_bytes() == raw

    # 写侧修复（D1）：截断量精确、幂等
    assert store.truncate_torn_tail(WRITER) == exp["discarded_bytes"]
    assert shard.read_bytes() == raw[: len(raw) - exp["discarded_bytes"]]
    assert store.truncate_torn_tail(WRITER) == 0


def test_p6_torn_tail_seq_unreadable(tmp_path: Path) -> None:
    """P6 金样本：末行 torn 且内含 seq 99 文本——next_seq 取完整行 +1 即 2，非 100。"""
    raw = (CORPUS / "torn_high_seq.jsonl").read_bytes()
    assert b'"seq"' in raw and b"99" in raw, "语料自检：撕裂行内含 seq 99 文本"
    store, _ = _prepare(tmp_path, "torn_high_seq.jsonl")
    assert store.next_seq(WRITER) == 2


def test_d1_recovery_close_loop(tmp_path: Path) -> None:
    """D1 闭环：截断 → 落 torn_tail_recovered（4007）→ 追加恢复正常、尾行闭合。"""
    store, shard = _prepare(tmp_path, "torn_tail.jsonl")
    discarded = store.truncate_torn_tail(WRITER)
    assert discarded == MANIFEST["torn_tail.jsonl"]["discarded_bytes"]
    events = list(store.read_shard(WRITER))
    prev = events[-1]
    recovered = Event(
        event_type="torn_tail_recovered",
        hlc=HLC(prev.hlc.wall_ms + 1, 0),
        seq=store.next_seq(WRITER),
        writer_id=WRITER,
        uuid_v7="01936b0a-7c00-7000-8000-0000000000f1",
        intent="d1-recovery",
        decision="allow",
        prev_hash=jcs_sha256_hex(prev.to_json_dict()),
        payload={"discarded_bytes": discarded},
    )
    line = json.dumps(recovered.to_json_dict(), ensure_ascii=False)
    uuid, seq = store.append_shard(WRITER, line)
    exp = MANIFEST["torn_tail.jsonl"]
    assert (uuid, seq) == (recovered.uuid_v7, exp["next_seq"])
    assert shard.read_bytes().endswith(b"\n")
    assert len(list(store.read_shard(WRITER))) == exp["events"] + 1
