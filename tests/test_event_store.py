"""JsonlEventStore 行为证人（L1）：追加 / 存原文 / seq 严格 +1 / 分片内去重 /
writer 一致性 / 行格式 / P7 跨分片边界 / 路径穿越防护。"""

import json
from pathlib import Path

import pytest
import uuid_utils

from harness.protocol.canonical import GENESIS_PREV_HASH, jcs_sha256_hex
from harness.protocol.event import Event, GeneratedEvent
from harness.protocol.hlc import HLC
from harness.substrate.event_store import (
    DuplicateUuidError,
    JsonlEventStore,
    MalformedLineError,
    SeqMismatchError,
    WriterMismatchError,
)

WALL = 1764057600000


class Chain:
    """测试辅助：按真实链构造事件行（与 tools/seed_corpus.py 同规则）。"""

    def __init__(self, writer_id: str = "main", wall: int = WALL) -> None:
        self.writer_id = writer_id
        self.wall = wall
        self.prev_dict: dict | None = None
        self.n = 0

    def prev_hash(self) -> str:
        if self.prev_dict is None:
            return GENESIS_PREV_HASH
        return jcs_sha256_hex(self.prev_dict)

    def line(
        self,
        event_type: str = "route_decision",
        *,
        seq: int | None = None,
        uuid: str | None = None,
        writer_id: str | None = None,
        payload: dict | None = None,
    ) -> str:
        event = Event(
            event_type=event_type,
            hlc=HLC(self.wall, self.n),
            seq=self.n if seq is None else seq,
            writer_id=self.writer_id if writer_id is None else writer_id,
            uuid_v7=str(uuid_utils.uuid7()) if uuid is None else uuid,
            intent="test",
            decision="allow",
            prev_hash=self.prev_hash(),
            payload=payload,
        )
        self.prev_dict = event.to_json_dict()
        self.n += 1
        return json.dumps(event.to_json_dict(), ensure_ascii=False)


def shard_file(tmp_path: Path, writer_id: str = "main") -> Path:
    return tmp_path / "events" / f"{writer_id}.jsonl"


class TestAppendAndRead:
    def test_roundtrip_verbatim_bytes(self, tmp_path: Path) -> None:
        """存原文：落盘字节 = 行原文 + LF，一字不差（JCS 只做哈希输入）。"""
        store = JsonlEventStore(tmp_path)
        chain = Chain()
        line = chain.line("unit_opened", payload={"unit_id": "u1"})
        uuid, seq = store.append_shard("main", line)
        assert (uuid, seq) == (chain.prev_dict["uuid_v7"], 0)  # type: ignore[index]
        assert shard_file(tmp_path).read_bytes() == line.encode("utf-8") + b"\n"

    def test_read_back_event_fields(self, tmp_path: Path) -> None:
        store = JsonlEventStore(tmp_path)
        chain = Chain()
        store.append_shard("main", chain.line("unit_opened", payload={"unit_id": "u1"}))
        store.append_shard("main", chain.line("unit_closed", payload={"unit_id": "u1"}))
        events = list(store.read_shard("main"))
        assert [e.event_type for e in events] == ["unit_opened", "unit_closed"]
        assert [e.seq for e in events] == [0, 1]
        assert events[0].payload == {"unit_id": "u1"}
        assert list(store.iter_lines("main")) == [
            json.dumps(e.to_json_dict(), ensure_ascii=False) for e in events
        ]

    def test_non_ascii_payload_roundtrip(self, tmp_path: Path) -> None:
        """ensure_ascii=False：中文原文直接落盘，读回字节一致。"""
        store = JsonlEventStore(tmp_path)
        chain = Chain()
        note = "中文①—治理语料"
        line = chain.line("route_decision", payload={"note": note})
        store.append_shard("main", line)
        raw = shard_file(tmp_path).read_bytes()
        assert note.encode("utf-8") in raw
        events = list(store.read_shard("main"))
        assert events[0].payload is not None
        assert events[0].payload["note"] == note

    def test_generated_event_roundtrip(self, tmp_path: Path) -> None:
        """生成型（tool_call）写入读回仍是 GeneratedEvent（注册表 kind 路由）。"""
        store = JsonlEventStore(tmp_path)
        uuid = str(uuid_utils.uuid7())
        event = GeneratedEvent(
            event_type="tool_call",
            hlc=HLC(WALL, 0),
            seq=0,
            writer_id="main",
            uuid_v7=uuid,
            intent="test",
            decision="allow",
            prev_hash=GENESIS_PREV_HASH,
            output_kind="tool_call",
            call_id=uuid,
            input_hash="11" * 32,
            model="test-model",
            prompt_version="t1",
            output_hash="22" * 32,
            payload={"tool": "fs.read"},
        )
        line = json.dumps(event.to_json_dict(), ensure_ascii=False)
        store.append_shard("main", line)
        events = list(store.read_shard("main"))
        assert isinstance(events[0], GeneratedEvent)
        assert events[0].call_id == uuid

    def test_missing_shard_is_empty_not_error(self, tmp_path: Path) -> None:
        store = JsonlEventStore(tmp_path)
        assert list(store.read_shard("ghost")) == []
        assert list(store.iter_lines("ghost")) == []
        assert store.next_seq("ghost") == 0
        assert store.truncate_torn_tail("ghost") == 0

    def test_append_creates_parent_dirs(self, tmp_path: Path) -> None:
        store = JsonlEventStore(tmp_path)
        chain = Chain(writer_id="worker-a")
        store.append_shard("worker-a", chain.line())
        assert shard_file(tmp_path, "worker-a").exists()


class TestSeqDiscipline:
    def test_seq_strict_plus_one(self, tmp_path: Path) -> None:
        store = JsonlEventStore(tmp_path)
        chain = Chain()
        store.append_shard("main", chain.line())  # seq 0
        with pytest.raises(SeqMismatchError, match="seq 必须为 1"):
            store.append_shard("main", chain.line(seq=2))  # 跳号
        with pytest.raises(SeqMismatchError, match="seq 必须为 1"):
            store.append_shard("main", chain.line(seq=0))  # 回退
        store.append_shard("main", chain.line(seq=1))  # seq 1 通过
        assert store.next_seq("main") == 2

    def test_seq_from_last_complete_line_after_truncation(
        self, tmp_path: Path
    ) -> None:
        """P6 行为面：末行 torn（含 seq 99 文本）不参与 seq 派生。"""
        store = JsonlEventStore(tmp_path)
        chain = Chain()
        line0 = chain.line()
        shard_file(tmp_path).parent.mkdir(parents=True)
        shard_file(tmp_path).write_bytes(
            line0.encode("utf-8") + b"\n" + b'{"schema_version":1,"seq":99,"xx'
        )
        assert store.next_seq("main") == 1


class TestDedup:
    def test_same_uuid_same_content_rejected(self, tmp_path: Path) -> None:
        store = JsonlEventStore(tmp_path)
        chain = Chain()
        line = chain.line()
        store.append_shard("main", line)
        with pytest.raises(DuplicateUuidError, match="P7"):
            store.append_shard("main", line)

    def test_same_uuid_different_content_rejected(self, tmp_path: Path) -> None:
        """同 uuid 不同内容同样在 L1 拦截；3004/3005 区分是 L2 职责。"""
        store = JsonlEventStore(tmp_path)
        chain = Chain()
        first = chain.line()
        store.append_shard("main", first)
        dup = Chain()
        dup.line()  # 推进链状态
        with pytest.raises(DuplicateUuidError):
            store.append_shard("main", dup.line(uuid=chain.prev_dict["uuid_v7"]))  # type: ignore[index]

    def test_cross_shard_same_uuid_allowed(self, tmp_path: Path) -> None:
        """P7 边界：分片内去重护不住跨分片；全局去重属 L2 重放期。"""
        store = JsonlEventStore(tmp_path)
        uuid = str(uuid_utils.uuid7())
        chain_main = Chain(writer_id="main")
        store.append_shard("main", chain_main.line(uuid=uuid))
        chain_worker = Chain(writer_id="worker-a")
        store.append_shard("worker-a", chain_worker.line(uuid=uuid))
        assert len(list(store.read_shard("main"))) == 1
        assert len(list(store.read_shard("worker-a"))) == 1


class TestWriterDiscipline:
    def test_writer_mismatch_rejected(self, tmp_path: Path) -> None:
        store = JsonlEventStore(tmp_path)
        chain = Chain()
        line = chain.line(writer_id="impostor")
        with pytest.raises(WriterMismatchError, match="writer-mismatch"):
            store.append_shard("main", line)

    @pytest.mark.parametrize("bad", ["../evil", "a/b", "a\\b", "", "has space"])
    def test_writer_id_path_traversal_blocked(
        self, tmp_path: Path, bad: str
    ) -> None:
        store = JsonlEventStore(tmp_path)
        with pytest.raises(ValueError, match="非法 writer_id"):
            store.append_shard(bad, "{}")
        with pytest.raises(ValueError, match="非法 writer_id"):
            store.shard_path(bad)


class TestLineFormat:
    def test_empty_line_rejected(self, tmp_path: Path) -> None:
        store = JsonlEventStore(tmp_path)
        with pytest.raises(MalformedLineError, match="不得为空"):
            store.append_shard("main", "")
        with pytest.raises(MalformedLineError, match="不得为空"):
            store.append_shard("main", "   ")

    def test_embedded_newline_rejected(self, tmp_path: Path) -> None:
        store = JsonlEventStore(tmp_path)
        with pytest.raises(MalformedLineError, match="一行一事件"):
            store.append_shard("main", '{"a":1}\n{"a":2}')
        with pytest.raises(MalformedLineError, match="一行一事件"):
            store.append_shard("main", '{"a":1}\r')

    def test_bad_json_rejected(self, tmp_path: Path) -> None:
        store = JsonlEventStore(tmp_path)
        with pytest.raises(MalformedLineError, match="JSON 非法"):
            store.append_shard("main", '{"no-closing')

    def test_duplicate_keys_rejected(self, tmp_path: Path) -> None:
        store = JsonlEventStore(tmp_path)
        with pytest.raises(MalformedLineError, match="重复"):
            store.append_shard("main", '{"schema_version":1,"schema_version":1}')

    def test_unregistered_event_type_rejected(self, tmp_path: Path) -> None:
        store = JsonlEventStore(tmp_path)
        raw = {
            "schema_version": 1,
            "event_type": "not_in_registry",
            "hlc": {"wall_ms": WALL, "logical": 0},
            "seq": 0,
            "writer_id": "main",
            "uuid_v7": str(uuid_utils.uuid7()),
            "intent": "t",
            "decision": "allow",
            "prev_hash": GENESIS_PREV_HASH,
        }
        with pytest.raises(MalformedLineError, match="未登记"):
            store.append_shard("main", json.dumps(raw, ensure_ascii=False))

    def test_complete_corrupt_line_fails_closed(self, tmp_path: Path) -> None:
        """完整行损坏 ≠ torn tail：读侧必须报错，不许静默跳过。"""
        store = JsonlEventStore(tmp_path)
        chain = Chain()
        line0 = chain.line()
        shard_file(tmp_path).parent.mkdir(parents=True)
        shard_file(tmp_path).write_bytes(line0.encode("utf-8") + b"\n" + b"NOT JSON\n")
        with pytest.raises(MalformedLineError, match="第 2 行"):
            list(store.read_shard("main"))

    def test_refuse_newer_schema_version(self, tmp_path: Path) -> None:
        store = JsonlEventStore(tmp_path)
        with pytest.raises(MalformedLineError, match="refuse-newer"):
            store.append_shard("main", '{"schema_version": 99}')


class TestTornTailSelfHeal:
    def test_append_truncates_torn_tail_before_write(self, tmp_path: Path) -> None:
        """写前截断（D1 自愈）：追加时撕裂尾被清掉，新行闭合。"""
        store = JsonlEventStore(tmp_path)
        chain = Chain()
        line0 = chain.line()
        line1 = chain.line()
        shard_file(tmp_path).parent.mkdir(parents=True)
        shard_file(tmp_path).write_bytes(
            line0.encode("utf-8") + b"\n" + line1.encode("utf-8")[:40]
        )
        store.append_shard("main", line1)
        data = shard_file(tmp_path).read_bytes()
        assert data == line0.encode("utf-8") + b"\n" + line1.encode("utf-8") + b"\n"
        assert len(list(store.read_shard("main"))) == 2


class TestReadSideExtensions:
    """读侧扩展：writer_ids（盘上事实枚举）/ torn_tail_bytes（D1 检测点）。"""

    def test_writer_ids_empty_repo(self, tmp_path: Path) -> None:
        assert JsonlEventStore(tmp_path).writer_ids() == ()

    def test_writer_ids_lists_existing_shards_sorted(self, tmp_path: Path) -> None:
        store = JsonlEventStore(tmp_path)
        for writer in ("worker-b", "main", "worker-a"):
            store.append_shard(writer, Chain(writer_id=writer).line())
        assert store.writer_ids() == ("main", "worker-a", "worker-b")

    def test_writer_ids_ignores_stray_files(self, tmp_path: Path) -> None:
        """events/ 下非分片形态的杂散文件不进清单（防误读）。"""
        store = JsonlEventStore(tmp_path)
        store.append_shard("main", Chain().line())
        events_dir = tmp_path / "events"
        (events_dir / ".tmp.jsonl").write_text("x", encoding="utf-8")
        (events_dir / "notes.txt").write_text("x", encoding="utf-8")
        assert store.writer_ids() == ("main",)

    def test_torn_tail_bytes_zero_when_closed(self, tmp_path: Path) -> None:
        store = JsonlEventStore(tmp_path)
        store.append_shard("main", Chain().line())
        assert store.torn_tail_bytes("main") == 0

    def test_torn_tail_bytes_reports_unclosed_tail(self, tmp_path: Path) -> None:
        """读时不动文件：只报告未闭合尾字节数。"""
        store = JsonlEventStore(tmp_path)
        line = Chain().line()
        shard_file(tmp_path).parent.mkdir(parents=True)
        shard_file(tmp_path).write_bytes(line.encode("utf-8") + b"\n" + b'{"torn')
        assert store.torn_tail_bytes("main") == len(b'{"torn')
        assert shard_file(tmp_path).read_bytes().endswith(b'{"torn')  # 文件未被动
