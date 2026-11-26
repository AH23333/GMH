"""CommitService：语义边界 commit（L2，架构 §7.4 / 蓝图 P14 / R5）。

职责（蓝图 §4：依赖 GitPort + ReplayService）：
- **确定性校验（fail-closed）**：重放 findings 非空（id_conflict / chain_break /
  torn_tail）或空流 → `CommitRejectedError`，拒绝 commit（3006 由调用方经 EWS
  audit 路径落盘，本服务不依赖 EWS——只读构造零写入先例与 ReplayService 同）；
- **trailer 锚点**：`Event-Seq` / `Event-Uuid` = 本 commit 内最后事件
  `(seq, uuid_v7)`，不从 commit hash 派生（squash merge 不破坏可寻址性）；
- **Event-Count 增量（P14）**：本 commit 覆盖 N 条 = 全序总数 − 上次锚点 uuid
  在全序中的位次（uuid 不在流中 → fail-closed 拒；零额外持久状态）；
- **Reversible 确定性聚合（R5）**：覆盖范围内出现 `tool_call` / `tool_result` /
  `handoff` 即 `no`（阶段 0 无 ToolRegistry 静态声明，unknown 按 no）；
  无工具/委派事件即 `yes`。零模型参与，可单测。
"""

from dataclasses import dataclass

from harness.substrate.git_port import GitPort
from harness.versioning.replay_service import ReplayService

#: trailer 键（封闭；新键先登记文档再使用）
TRAILER_EVENT_SEQ = "Event-Seq"
TRAILER_EVENT_UUID = "Event-Uuid"
TRAILER_EVENT_COUNT = "Event-Count"
TRAILER_REVERSIBLE = "Reversible"
#: LF-12：`Event-Seq` 是 per-writer seq 非全局序号——补 writer 身份防跨分片误比
TRAILER_EVENT_WRITER = "Event-Writer"

#: Reversible 聚合的覆盖范围事件（工具/委派——已执行副作用载体）
_REVERSIBLE_SCOPE_EVENT_TYPES = frozenset({"tool_call", "tool_result", "handoff"})


class CommitRejectedError(Exception):
    """建议 commit 未过确定性校验（3006 载体；reason 非空进 payload）。"""


@dataclass(frozen=True)
class CommitReceipt:
    """commit 回执：git hash + 锚点 + 增量计数。"""

    commit_hash: str
    event_seq: int
    event_uuid: str
    event_count: int
    total_events: int


class CommitService:
    """语义边界 commit 服务（主进程单例；只读构造，写入只经 GitPort）。"""

    def __init__(self, git_port: GitPort, replay_service: ReplayService) -> None:
        self._git_port = git_port
        self._replay_service = replay_service

    def commit(self, subject: str) -> CommitReceipt:
        """确定性校验 → trailer 聚合 → git commit；拒即 CommitRejectedError。"""
        result = self._replay_service.replay()
        if result.id_conflicts:
            msg = f"重放 findings 非空（id_conflict × {len(result.id_conflicts)}），拒绝 commit"
            raise CommitRejectedError(msg)
        if result.chain_breaks:
            msg = f"重放 findings 非空（chain_break × {len(result.chain_breaks)}），拒绝 commit"
            raise CommitRejectedError(msg)
        if result.torn_tails:
            msg = f"重放 findings 非空（torn_tail × {len(result.torn_tails)}），拒绝 commit"
            raise CommitRejectedError(msg)
        events = result.events
        if not events:
            raise CommitRejectedError("空事件流：无锚点可 commit")
        tail = events[-1]
        prev_trailers = self._git_port.last_trailers()
        baseline_index = -1
        if prev_trailers is not None:
            prev_uuid = prev_trailers.get(TRAILER_EVENT_UUID)
            if prev_uuid == tail.uuid_v7:
                raise CommitRejectedError("无新事件：上次锚点即当前尾事件")
            if prev_uuid is not None:
                for index, event in enumerate(events):
                    if event.uuid_v7 == prev_uuid:
                        baseline_index = index
                        break
                if baseline_index < 0:
                    raise CommitRejectedError(
                        f"上次锚点 uuid {prev_uuid} 不在事件流中（历史改写？），拒绝 commit"
                    )
        covered = events[baseline_index + 1 :]
        reversible = not any(
            event.event_type in _REVERSIBLE_SCOPE_EVENT_TYPES for event in covered
        )
        trailers = {
            TRAILER_EVENT_SEQ: str(tail.seq),
            TRAILER_EVENT_UUID: tail.uuid_v7,
            TRAILER_EVENT_WRITER: tail.writer_id,
            TRAILER_EVENT_COUNT: str(len(covered)),
            TRAILER_REVERSIBLE: "yes" if reversible else "no",
        }
        commit_hash = self._git_port.commit(subject, trailers)
        return CommitReceipt(
            commit_hash=commit_hash,
            event_seq=tail.seq,
            event_uuid=tail.uuid_v7,
            event_count=len(covered),
            total_events=len(events),
        )
