"""ReplayService：重放（L2，架构 7.3 重放与查询路径；蓝图 §3 replay_service.py）。

统一原则（架构 7.3）：**去重与链校验都基于原始存储行**——"同内容"以原始行
JCS hash 为准（jcs_sha256_hex(loads_strict(line))），upcast 补的默认值会让
两条不同原始行变成相同对象，据此去重会误丢真实事件；展示与查询才用 upcast
后的 Event（parse_stored_line，weak upcast + refuse-newer）。

- **全序**：输出事件按 OrderKey 四元组排序（`sort_events` 唯一排序入口）；
- **全局去重（P7）**：内存 uuid_v7 → JCS hash 索引（阶段 0 规模够用；
  SQLite 触发后转持久表，架构 4 触发条件表）：
  - 同 uuid 同内容 → 安全去重，记 DuplicateFinding（保留份规则：链校验通过
    者优先，同则 OrderKey 在前者；"保留的那份必须是能通过链校验的原始行"）；
  - 同 uuid 不同内容 → IdConflict：**冲突 uuid 的全部副本退出事件流**
    （不替人工选边，fail-closed），findings 保真全部副本 (writer, seq,
    content_hash) 供人工裁决队列消费；已批准裁决（3002 kind=
    id_conflict_resolution + 3003 回指成对，bootstrap.resolve_id_conflict
    落账）的 chosen 副本**回填入流**（S9"经审批流回填"，二次 §10；
    findings 照报——冲突事实留痕）；
- **链校验（可选，默认开）**：per-writer 原始行链——prev_hash == 前行 JCS
  hash（genesis == GENESIS_PREV_HASH，P4）+ seq 严格 +1；断裂记 ChainBreak
  并继续（报告全部断裂，不中断重放）；**尾部合法追加不误报**（证人
  test_chain_tamper.py）；
- **torn tail（D1）**：读时容忍（iter_lines 丢未闭合尾行），TornTailFinding
  报告 writer × 字节数；截断 + 落 4007 `torn_tail_recovered` 属会话启动
  恢复流（checked 路径），不在只读重放内做；
- **已记录判定读取（P1）**：重放只读已落盘事件（assemble_select /
  classifier 判定结果），绝不重跑 classifier；
- **只读契约**：本服务零写入——`duplicate_detected` / `id_conflict` 审计
  事件由调用方（会话/CLI）依 findings 经 EventWriteService.append_event_audit
  落盘（蓝图 §4：ReplayService 依赖仅 EventStore）；
- 完整行损坏 fail-closed：parse_stored_line 抛 MalformedLineError 即中止
  重放（完整行不属 torn tail 容忍范围）。
"""

from dataclasses import dataclass

from harness.protocol.canonical import (
    GENESIS_PREV_HASH,
    jcs_sha256_hex,
    loads_strict,
)
from harness.protocol.event import Event
from harness.protocol.order import OrderKey, sort_events
from harness.substrate.event_store import EventStore, parse_stored_line


@dataclass(frozen=True)
class ChainBreak:
    """链断裂：writer × 断点 seq × 类型（prev_hash / seq）+ 细节。"""

    writer_id: str
    seq: int | None
    kind: str  # "prev_hash" | "seq"
    detail: str


@dataclass(frozen=True)
class DuplicateFinding:
    """跨分片同 uuid 同内容（安全去重，构想"去重规则"）。"""

    uuid_v7: str
    content_hash: str
    kept_writer_id: str
    kept_seq: int
    duplicate_writer_id: str
    duplicate_seq: int


@dataclass(frozen=True)
class ConflictCopy:
    """id_conflict 单副本坐标（writer × seq × 原始行 JCS hash）。"""

    writer_id: str
    seq: int
    content_hash: str


@dataclass(frozen=True)
class IdConflict:
    """跨分片同 uuid 不同内容：全部副本退出事件流，进人工裁决队列。"""

    uuid_v7: str
    copies: tuple[ConflictCopy, ...]


@dataclass(frozen=True)
class TornTailFinding:
    """未闭合尾行（D1 检测点）：读时容忍不动文件。"""

    writer_id: str
    discarded_bytes: int


@dataclass(frozen=True)
class ReplayResult:
    """重放结果：全序事件（去重后）+ 全部异常发现。"""

    events: tuple[Event, ...]
    duplicates: tuple[DuplicateFinding, ...]
    id_conflicts: tuple[IdConflict, ...]
    chain_breaks: tuple[ChainBreak, ...]
    torn_tails: tuple[TornTailFinding, ...]


@dataclass(frozen=True)
class _Record:
    """单行重放中间态：原始行哈希与链状态 + 解析后事件。"""

    writer_id: str
    seq: int
    content_hash: str
    event: Event
    chain_ok: bool


class ReplayService:
    """重放服务（主进程单例，蓝图 §4；依赖仅 EventStore——只读契约）。"""

    def __init__(self, event_store: EventStore) -> None:
        self._event_store = event_store

    def replay(self, *, verify_chain: bool = True) -> ReplayResult:
        """全量重放：枚举盘上分片 → 链校验 → 全局去重 → OrderKey 全序。"""
        records: list[_Record] = []
        chain_breaks: list[ChainBreak] = []
        torn_tails: list[TornTailFinding] = []
        for writer_id in self._event_store.writer_ids():
            torn = self._event_store.torn_tail_bytes(writer_id)
            if torn:
                torn_tails.append(TornTailFinding(writer_id, torn))
            records.extend(
                self._replay_shard(
                    writer_id, verify_chain=verify_chain, chain_breaks=chain_breaks
                )
            )
        events, duplicates, id_conflicts = self._dedup(
            records, self._resolution_map(records)
        )
        return ReplayResult(
            events=tuple(sort_events(events)),
            duplicates=tuple(duplicates),
            id_conflicts=tuple(id_conflicts),
            chain_breaks=tuple(chain_breaks),
            torn_tails=tuple(torn_tails),
        )

    def locate_first_unverifiable_line(self, writer_id: str) -> int | None:
        """首个未通过链校验的完整行下标（0 基；丙-2 重建定位用）。

        与 _replay_shard 同规则同口径（prev_hash + seq 严格 +1，genesis
        起步）；完整行 JSON 形坏（loads_strict 抛）亦计为不可验证行——
        全链绿返回 None（只读，不动文件）。
        """
        expected_prev: str | None = None
        expected_seq: int | None = None
        for index, line in enumerate(self._event_store.iter_lines(writer_id)):
            try:
                raw = loads_strict(line)
            except ValueError:
                return index
            if not isinstance(raw, dict):
                return index
            want_prev = GENESIS_PREV_HASH if expected_prev is None else expected_prev
            want_seq = 0 if expected_seq is None else expected_seq + 1
            if raw.get("prev_hash") != want_prev or raw.get("seq") != want_seq:
                return index
            expected_prev = jcs_sha256_hex(raw)
            expected_seq = raw["seq"] if isinstance(raw.get("seq"), int) else None
        return None

    @staticmethod
    def _resolution_map(
        records: list[_Record],
    ) -> dict[str, tuple[str, int]]:
        """已批准的 id_conflict 裁决映射（S9 回填消费；二次 §10"经审批流回填"）。

        3002（payload kind=id_conflict_resolution，载冲突 uuid+chosen 坐标）与
        3003（approval_required_uuid 回指该 3002）成对且批准在案 → 冲突 uuid 的
        chosen 副本回填入流；缺批准（半程裁决）不生效——fail-closed 与全副本
        退出判定一致。
        """
        required: dict[str, dict[str, object]] = {}
        for record in records:
            if record.event.event_type != "3002":
                continue
            payload = record.event.payload
            if not isinstance(payload, dict):
                continue
            if payload.get("kind") != "id_conflict_resolution":
                continue
            required[record.event.uuid_v7] = payload
        granted: set[str] = set()
        for record in records:
            if record.event.event_type != "3003":
                continue
            payload = record.event.payload
            if not isinstance(payload, dict):
                continue
            ref = payload.get("approval_required_uuid")
            if isinstance(ref, str) and ref in required:
                granted.add(ref)
        resolutions: dict[str, tuple[str, int]] = {}
        for required_uuid, payload in required.items():
            if required_uuid not in granted:
                continue
            conflict_uuid = payload.get("uuid_v7")
            chosen_writer = payload.get("chosen_writer_id")
            chosen_seq = payload.get("chosen_seq")
            if (
                isinstance(conflict_uuid, str)
                and isinstance(chosen_writer, str)
                and isinstance(chosen_seq, int)
            ):
                resolutions[conflict_uuid] = (chosen_writer, chosen_seq)
        return resolutions

    def _replay_shard(
        self,
        writer_id: str,
        *,
        verify_chain: bool,
        chain_breaks: list[ChainBreak],
    ) -> list[_Record]:
        """单分片：原始行哈希 + 链校验 + 解析（完整行损坏 fail-closed）。"""
        records: list[_Record] = []
        expected_prev: str | None = None  # None = 期待 genesis
        expected_seq: int | None = None
        for line in self._event_store.iter_lines(writer_id):
            raw = loads_strict(line)
            if not isinstance(raw, dict):
                msg = f"{writer_id} 分片存在非对象完整行（fail-closed）"
                raise ValueError(msg)
            content_hash = jcs_sha256_hex(raw)
            chain_ok = True
            if verify_chain:
                seq = raw.get("seq")
                prev_hash = raw.get("prev_hash")
                want_prev = GENESIS_PREV_HASH if expected_prev is None else expected_prev
                if prev_hash != want_prev:
                    chain_ok = False
                    chain_breaks.append(
                        ChainBreak(
                            writer_id=writer_id,
                            seq=seq if isinstance(seq, int) else None,
                            kind="prev_hash",
                            detail=f"prev_hash={prev_hash!r}，期待前行 JCS hash {want_prev}",
                        )
                    )
                want_seq = 0 if expected_seq is None else expected_seq + 1
                if seq != want_seq:
                    chain_ok = False
                    chain_breaks.append(
                        ChainBreak(
                            writer_id=writer_id,
                            seq=seq if isinstance(seq, int) else None,
                            kind="seq",
                            detail=f"seq={seq!r}，期待 {want_seq}（严格 +1）",
                        )
                    )
                expected_prev = content_hash
                expected_seq = seq if isinstance(seq, int) else None
            event = parse_stored_line(line)
            records.append(
                _Record(
                    writer_id=writer_id,
                    seq=event.seq,
                    content_hash=content_hash,
                    event=event,
                    chain_ok=chain_ok,
                )
            )
        return records

    def _dedup(
        self,
        records: list[_Record],
        resolutions: dict[str, tuple[str, int]],
    ) -> tuple[list[Event], list[DuplicateFinding], list[IdConflict]]:
        """全局 uuid 去重（P7）：同内容安全去重；异内容全副本退出事件流
        （已批准裁决的 chosen 副本回填入流——S9 回填，findings 照报留痕）。"""
        by_uuid: dict[str, list[_Record]] = {}
        for record in records:
            by_uuid.setdefault(record.event.uuid_v7, []).append(record)
        events: list[Event] = []
        duplicates: list[DuplicateFinding] = []
        id_conflicts: list[IdConflict] = []
        for uuid_v7, group in by_uuid.items():
            hashes = {record.content_hash for record in group}
            if len(group) == 1:
                events.append(group[0].event)
                continue
            if len(hashes) == 1:
                kept, rest = self._pick_kept(group)
                events.append(kept.event)
                for record in rest:
                    duplicates.append(
                        DuplicateFinding(
                            uuid_v7=uuid_v7,
                            content_hash=kept.content_hash,
                            kept_writer_id=kept.writer_id,
                            kept_seq=kept.seq,
                            duplicate_writer_id=record.writer_id,
                            duplicate_seq=record.seq,
                        )
                    )
            else:
                resolution = resolutions.get(uuid_v7)
                chosen = None
                if resolution is not None:
                    chosen = next(
                        (
                            record
                            for record in group
                            if (record.writer_id, record.seq) == resolution
                        ),
                        None,
                    )
                if chosen is not None:
                    events.append(chosen.event)
                id_conflicts.append(
                    IdConflict(
                        uuid_v7=uuid_v7,
                        copies=tuple(
                            ConflictCopy(
                                writer_id=record.writer_id,
                                seq=record.seq,
                                content_hash=record.content_hash,
                            )
                            for record in self._ordered(group)
                        ),
                    )
                )
        return events, duplicates, id_conflicts

    @staticmethod
    def _pick_kept(group: list[_Record]) -> tuple[_Record, list[_Record]]:
        """保留份：链校验通过者优先；同则 OrderKey 在前者。其余为重复副本。"""
        ordered = ReplayService._ordered(group)
        kept = next((r for r in ordered if r.chain_ok), ordered[0])
        rest = [r for r in ordered if r is not kept]
        return kept, rest

    @staticmethod
    def _ordered(group: list[_Record]) -> list[_Record]:
        """组内确定性序：OrderKey（wall, logical, writer, seq）——LF-14：
        直接复用 protocol.order 唯一排序入口的键提取，不内联四元组。"""
        return sorted(group, key=lambda r: OrderKey.from_event(r.event))
