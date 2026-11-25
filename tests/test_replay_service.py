"""ReplayService 证人（蓝图 §3 replay_service.py；架构 7.3 统一原则）。

覆盖：全序（OrderKey）、全局去重（P7 同 uuid 同内容→安全去重）、
id_conflict（同 uuid 异内容→全副本退出事件流）、链校验（默认开、可选关、
报全部断裂）、torn tail 报告（只读不动文件）、金样本语料复用
（torn_tail.jsonl → events/main.jsonl → 4 事件 + 55 字节 finding）。

约定：语料与测试构造全部 writer="main"（与金样本一致）；副本/冲突场景
用 worker-* 构造第二、第三分片。
"""

import json
import shutil
from pathlib import Path

from harness.protocol.canonical import jcs_sha256_hex
from harness.protocol.event import Event
from harness.protocol.hlc import HLC
from harness.substrate.event_store import JsonlEventStore
from harness.versioning.replay_service import (
    DuplicateFinding,
    ReplayService,
    TornTailFinding,
)

CORPUS = Path(__file__).resolve().parent / "golden" / "torn_tail_corpus"
MANIFEST: dict = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))


class Chain:
    """测试辅助：按真实链构造事件行（writer 可换，与 seed_corpus 同规则）。"""

    def __init__(self, writer_id: str = "main", wall: int = 1_700_000_000_000) -> None:
        self.writer_id = writer_id
        self.wall = wall
        self.prev_dict: dict | None = None
        self.n = 0

    def prev_hash(self) -> str:
        if self.prev_dict is None:
            return "0" * 64
        return jcs_sha256_hex(self.prev_dict)

    def event(
        self,
        event_type: str = "route_decision",
        *,
        uuid: str,
        seq: int | None = None,
        wall: int | None = None,
    ) -> Event:
        event = Event(
            event_type=event_type,
            hlc=HLC(wall if wall is not None else self.wall, self.n),
            seq=self.n if seq is None else seq,
            writer_id=self.writer_id,
            uuid_v7=uuid,
            intent="replay-test",
            decision="allow",
            prev_hash=self.prev_hash(),
            payload=None,
        )
        self.prev_dict = event.to_json_dict()
        self.n += 1
        return event

    def line(
        self,
        event_type: str = "route_decision",
        *,
        uuid: str,
        seq: int | None = None,
        wall: int | None = None,
    ) -> str:
        return json.dumps(
            self.event(event_type, uuid=uuid, seq=seq, wall=wall).to_json_dict(),
            ensure_ascii=False,
        )


def uuid1() -> str:
    return "01936b0a-7c00-7000-8000-000000000001"


def uuid2() -> str:
    return "01936b0a-7c00-7000-8000-000000000002"


def make_store(tmp_path: Path) -> JsonlEventStore:
    return JsonlEventStore(tmp_path)


def append(store: JsonlEventStore, writer: str, line: str) -> None:
    store.append_shard(writer, line)


def raw_write(store: JsonlEventStore, writer: str, lines: list[str]) -> None:
    """直写分片文件：模拟分片被抄送/备份恢复（绕开 append 的 writer 绑定）。"""
    shard = tmp_shard(store, writer)
    shard.parent.mkdir(parents=True, exist_ok=True)
    with shard.open("a", encoding="utf-8", newline="\n") as fh:
        for line in lines:
            fh.write(line + "\n")


def tmp_shard(store: JsonlEventStore, writer: str) -> Path:
    return Path(store._root) / "events" / f"{writer}.jsonl"


class TestTotalOrder:
    def test_multi_writer_sorted_by_orderkey(self, tmp_path: Path) -> None:
        """全序：跨 writer 按 OrderKey（wall, logical, writer, seq）合并。"""
        store = make_store(tmp_path)
        # worker-b 事件 wall 更早，必须排在 main 前
        append(store, "main", Chain("main", wall=2_000).line(uuid=uuid1()))
        append(store, "worker-b", Chain("worker-b", wall=1_000).line(uuid=uuid2()))
        result = ReplayService(store).replay()
        assert [e.writer_id for e in result.events] == ["worker-b", "main"]

    def test_empty_repo(self, tmp_path: Path) -> None:
        result = ReplayService(make_store(tmp_path)).replay()
        assert result.events == ()
        assert result.duplicates == ()
        assert result.id_conflicts == ()
        assert result.chain_breaks == ()
        assert result.torn_tails == ()


class TestDedup:
    def test_same_uuid_same_content_across_shards(self, tmp_path: Path) -> None:
        """P7：跨分片同 uuid 同原始行（分片被整份抄送）→ 保留一份 + finding。"""
        store = make_store(tmp_path)
        line = Chain("main", wall=1_000).line(uuid=uuid1())
        append(store, "main", line)
        raw_write(store, "worker-a", [line])  # worker-a 抄送了 main 的行
        result = ReplayService(store).replay()
        assert len(result.events) == 1
        assert result.events[0].uuid_v7 == uuid1()
        assert len(result.duplicates) == 1
        dup = result.duplicates[0]
        assert dup.uuid_v7 == uuid1()
        assert dup.kept_writer_id == "main"  # OrderKey：writer "main" < "worker-a"
        assert dup.duplicate_writer_id == "worker-a"
        assert result.id_conflicts == ()

    def test_upcast_not_used_for_dedup(self, tmp_path: Path) -> None:
        """统一原则：去重哈希基于原始行——多一个可选字段的副本是冲突而非去重。"""
        store = make_store(tmp_path)
        line = Chain("main", wall=1_000).line(uuid=uuid1())
        raw_write(store, "main", [line])
        # 副本行改了 intent（原始行字节不同 → content_hash 不同 → 冲突而非去重）
        variant = json.loads(line)
        variant["intent"] = "tampered-copy"
        raw_write(store, "worker-a", [json.dumps(variant, ensure_ascii=False)])
        result = ReplayService(store).replay()
        assert len(result.id_conflicts) == 1
        assert result.id_conflicts[0].uuid_v7 == uuid1()
        assert len(result.events) == 0  # 全副本退出事件流

    def test_duplicate_line_within_same_shard(self, tmp_path: Path) -> None:
        """同分片整行重复（同 uuid 同内容）→ 去重；原始链诚实报断裂。

        L1 append 本就拒绝分片内重复 uuid（DuplicateUuidError），盘上出现
        整行重复即异常形态：去重保数据不丢（构想 176-180），链校验对原始
        行序列照实报 prev_hash/seq 双断裂（fail-closed，不静默洗白）。
        """
        store = make_store(tmp_path)
        line = Chain("main").line(uuid=uuid1())
        raw_write(store, "main", [line, line])  # 盘上重复（append 拦不住的形态）
        result = ReplayService(store).replay()
        assert len(result.events) == 1
        assert len(result.duplicates) == 1
        assert result.duplicates[0].kept_writer_id == "main"
        assert result.duplicates[0].duplicate_writer_id == "main"
        assert {b.kind for b in result.chain_breaks} == {"prev_hash", "seq"}


class TestIdConflict:
    def test_same_uuid_different_content_all_copies_out(self, tmp_path: Path) -> None:
        """同 uuid 异内容：全部副本退出事件流，findings 保全副本坐标。"""
        store = make_store(tmp_path)
        line_main = Chain("main", wall=1_000).line(uuid=uuid1())
        append(store, "main", line_main)
        # worker-a 用同 uuid 但不同 intent → 不同原始行
        chain_b = Chain("worker-a", wall=1_000)
        event_b = chain_b.event("route_decision", uuid=uuid1())
        event_b_dict = event_b.to_json_dict()
        event_b_dict["intent"] = "conflicting-copy"
        append(store, "worker-a", json.dumps(event_b_dict, ensure_ascii=False))
        result = ReplayService(store).replay()
        assert result.events == ()
        assert len(result.id_conflicts) == 1
        conflict = result.id_conflicts[0]
        assert conflict.uuid_v7 == uuid1()
        assert len(conflict.copies) == 2
        assert [c.writer_id for c in conflict.copies] == ["main", "worker-a"]
        assert {c.content_hash for c in conflict.copies}.__len__() == 2

    def test_conflict_excluded_but_others_flow(self, tmp_path: Path) -> None:
        """冲突 uuid 退场，其余事件正常进全序。"""
        store = make_store(tmp_path)
        chain = Chain("main", wall=1_000)
        append(store, "main", chain.line(uuid=uuid1()))
        conflicting = dict(chain.event("route_decision", uuid=uuid2()).to_json_dict())
        conflicting["intent"] = "copy-a"
        append(store, "main", json.dumps(conflicting, ensure_ascii=False))
        chain_b = Chain("worker-a", wall=1_000)
        event_b = chain_b.event("route_decision", uuid=uuid2())
        dict_b = event_b.to_json_dict()
        dict_b["intent"] = "copy-b"
        append(store, "worker-a", json.dumps(dict_b, ensure_ascii=False))
        result = ReplayService(store).replay()
        assert [e.uuid_v7 for e in result.events] == [uuid1()]
        assert [c.uuid_v7 for c in result.id_conflicts] == [uuid2()]


class TestChainVerification:
    def test_clean_chain_no_breaks(self, tmp_path: Path) -> None:
        store = make_store(tmp_path)
        chain = Chain("main")
        append(store, "main", chain.line(uuid=uuid1()))
        append(store, "main", chain.line(uuid=uuid2()))
        result = ReplayService(store).replay()
        assert result.chain_breaks == ()
        assert len(result.events) == 2

    def test_verify_chain_false_skips_check(self, tmp_path: Path) -> None:
        """verify_chain=False：断裂链照常重放（展示路径）。"""
        store = make_store(tmp_path)
        chain = Chain("main")
        line0 = chain.line(uuid=uuid1())
        # 独立链（不接 line0 的 hash）→ 若校验必断
        fresh = Chain("main").line(uuid=uuid2())
        append(store, "main", line0)
        raw_write(store, "main", [fresh])  # append 会拒（seq 重复），盘上直写
        result = ReplayService(store).replay(verify_chain=False)
        assert result.chain_breaks == ()
        assert len(result.events) == 2

    def test_seq_gap_reports_break_and_continues(self, tmp_path: Path) -> None:
        """seq 断裂记 ChainBreak 并继续（报全部断裂不中断）。"""
        store = make_store(tmp_path)
        chain = Chain("main")
        line0 = chain.line(uuid=uuid1())
        line2 = chain.line(uuid=uuid2(), seq=2)  # seq 0→2 跳号
        append(store, "main", line0)
        raw_write(store, "main", [line2])  # append 会拒 seq 跳号，盘上直写
        result = ReplayService(store).replay()
        kinds = [b.kind for b in result.chain_breaks]
        assert kinds == ["seq"]
        assert result.chain_breaks[0].writer_id == "main"
        assert result.chain_breaks[0].seq == 2
        assert len(result.events) == 2  # 断裂不中断重放

    def test_prev_hash_break_reports_all(self, tmp_path: Path) -> None:
        """prev_hash 断裂：逐行报出，直到链恢复。"""
        store = make_store(tmp_path)
        chain = Chain("main")
        line0 = chain.line(uuid=uuid1())
        # 孤儿行：seq 正确接续（1）但 prev_hash 回到 genesis → 仅 prev_hash 臂断
        orphan_chain = Chain("main")
        orphan = orphan_chain.line(uuid=uuid2(), seq=1)
        append(store, "main", line0)
        append(store, "main", orphan)
        result = ReplayService(store).replay()
        assert [b.kind for b in result.chain_breaks] == ["prev_hash"]
        assert result.chain_breaks[0].writer_id == "main"
        assert len(result.events) == 2


class TestTornTailReport:
    def test_corpus_torn_tail_reported(self, tmp_path: Path) -> None:
        """金样本语料复用：torn_tail.jsonl → 4 事件 + 55 字节 finding。"""
        store = make_store(tmp_path)
        shard = tmp_path / "events" / "main.jsonl"
        shard.parent.mkdir(parents=True)
        shutil.copy(CORPUS / "torn_tail.jsonl", shard)
        result = ReplayService(store).replay()
        exp = MANIFEST["torn_tail.jsonl"]
        assert len(result.events) == exp["events"]
        assert result.torn_tails == (
            TornTailFinding(writer_id="main", discarded_bytes=exp["discarded_bytes"]),
        )
        # 只读契约：重放不动分片
        assert shard.read_bytes() == (CORPUS / "torn_tail.jsonl").read_bytes()
        # 撕裂行不进事件流，链校验对完整行不误报
        assert result.chain_breaks == ()

    def test_corpus_clean_no_torn_finding(self, tmp_path: Path) -> None:
        store = make_store(tmp_path)
        shard = tmp_path / "events" / "main.jsonl"
        shard.parent.mkdir(parents=True)
        shutil.copy(CORPUS / "clean.jsonl", shard)
        result = ReplayService(store).replay()
        assert result.torn_tails == ()
        assert len(result.events) == MANIFEST["clean.jsonl"]["events"]

    def test_corpus_torn_only_zero_events(self, tmp_path: Path) -> None:
        store = make_store(tmp_path)
        shard = tmp_path / "events" / "main.jsonl"
        shard.parent.mkdir(parents=True)
        shutil.copy(CORPUS / "torn_only.jsonl", shard)
        result = ReplayService(store).replay()
        assert result.events == ()
        assert result.torn_tails[0].discarded_bytes == MANIFEST["torn_only.jsonl"][
            "discarded_bytes"
        ]

    def test_findings_dataclass_shape(self, tmp_path: Path) -> None:
        """数据类形态速记：ChainBreak/DuplicateFinding/IdConflict/TornTailFinding。"""
        store = make_store(tmp_path)
        line = Chain("main").line(uuid=uuid1())
        raw_write(store, "main", [line, line])  # 盘上整行重复（崩溃重试形态）
        result = ReplayService(store).replay()
        dup = result.duplicates[0]
        assert isinstance(dup, DuplicateFinding)
        assert dup.content_hash == jcs_sha256_hex(json.loads(line))
        assert isinstance(result.events, tuple)
