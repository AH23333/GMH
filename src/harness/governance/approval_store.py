"""ApprovalStore：审批状态存储协议 + 空实现（L4，蓝图 §L4）。

- 阶段 0 不注册：事件流即审批状态——`approval_required`（3002）当刻落盘
  就是持久化记录（架构 7.2"为什么必须当刻落事件"），无独立存储需求；
- TTL / 批量挂起（蓝图：`approval_required` 的 TTL 与批量）在真实
  高频审批场景接入时再实例化，届时 PEP 落 3002 后同步 save；
- ApprovalRecord 为审批挂起记录的值对象：required_id 即 3002 事件
  uuid_v7（主键），created_at_ms 供 TTL 过期判定。
"""

from typing import Protocol

from pydantic import BaseModel, ConfigDict


class ApprovalRecord(BaseModel):
    """审批挂起记录（阶段 0 仅协议值对象，不落盘）。"""

    model_config = ConfigDict(extra="forbid", frozen=True)

    required_id: str
    session_id: str
    actor: str
    resource: str
    created_at_ms: int


class ApprovalStore(Protocol):
    """审批状态存储协议（TTL / 批量场景；阶段 0 不注册实例）。"""

    def save(self, record: ApprovalRecord) -> None:
        """登记一条审批挂起（3002 落盘后调用）。"""
        ...

    def get(self, required_id: str) -> ApprovalRecord | None:
        """按 3002 事件 uuid 查询挂起记录。"""
        ...

    def expire(self, now_ms: int) -> int:
        """清理过期挂起，返回清理条数（TTL 语义由实现定义）。"""
        ...


class NullApprovalStore:
    """空实现：save 静默、get 恒 None、expire 恒 0（阶段 0 占位）。"""

    def save(self, record: ApprovalRecord) -> None:
        return None

    def get(self, required_id: str) -> ApprovalRecord | None:
        return None

    def expire(self, now_ms: int) -> int:
        return 0


# ---------- B3 真实现（R-2 升必须；二次 §5.2/§3.3 迁移注）----------

from enum import StrEnum

from harness.protocol.event import Event
from harness.protocol.refs import ApprovalRef


class ApprovalState(StrEnum):
    """S1 审批状态机（二次 §5.2）：expired 为读时求值（TTL 不暂停）。"""

    REQUIRED = "required"
    GRANTED = "granted"
    DENIED = "denied"
    EXPIRED = "expired"
    REVOKED = "revoked"
    CONSUMED = "consumed"


class ReplayApprovalStore:
    """审批状态机视图载体（事件流即审批状态；读时求值，零内存态/零后台）。

    状态重建（重放全序一次扫描）：
    - 3002 → required（required_id=3002 事件 uuid_v7；created_at_ms=HLC wall）；
    - 3003（payload.approval_required_uuid）→ granted（granted_id=3003 uuid）；
    - 3013（同键）→ denied；2005（同键，作废已批未消费）→ revoked；
    - 原操作带 approval_ref（granted_id 对上）→ consumed（一次性消费）；
    - TTL 读时求值：required 且 now-created_at > ttl → expired（G4：冻结不暂停）。
    队列年龄信号（初设 §1.4 L4 行）：挂起数 / 最老年龄 / TTL 剩余最小值。
    gaps：granted 且无任何事件带该 granted_id 的 approval_ref → 批准后崩溃缺口
    （对账职责，二次 §3.3 迁移注）。
    """

    def __init__(self, query, ttl_ms: int | None = None) -> None:
        self._query = query  # QueryService 兼容：ordered_events()
        self._ttl_ms = ttl_ms

    def _rebuild(self) -> dict[str, dict]:
        rows: dict[str, dict] = {}
        for ev in self._query.ordered_events():
            payload = ev.payload or {}
            if ev.event_type == "3002":
                rows[ev.uuid_v7] = {
                    "record": ApprovalRecord(
                        required_id=ev.uuid_v7,
                        session_id=str(payload.get("session_id") or ""),
                        actor=str(payload.get("actor") or ""),
                        resource=str(payload.get("resource") or ""),
                        created_at_ms=ev.hlc.wall_ms,
                    ),
                    "state": ApprovalState.REQUIRED,
                    "granted_id": None,
                }
            elif ev.event_type == "3003":
                rid = payload.get("approval_required_uuid")
                if rid in rows and rows[rid]["state"] == ApprovalState.REQUIRED:
                    rows[rid]["state"] = ApprovalState.GRANTED
                    rows[rid]["granted_id"] = ev.uuid_v7
            elif ev.event_type == "3013":
                rid = payload.get("approval_required_uuid")
                if rid in rows and rows[rid]["state"] == ApprovalState.REQUIRED:
                    rows[rid]["state"] = ApprovalState.DENIED
            elif ev.event_type == "2005":
                rid = payload.get("approval_required_uuid")
                if rid in rows and rows[rid]["state"] in (
                    ApprovalState.REQUIRED, ApprovalState.GRANTED,
                ):
                    rows[rid]["state"] = ApprovalState.REVOKED
            elif ev.approval_ref is not None:
                rid = ev.approval_ref.required_id
                if rid in rows and rows[rid]["state"] == ApprovalState.GRANTED:
                    rows[rid]["state"] = ApprovalState.CONSUMED
        return rows

    def _evaluated_state(self, row: dict, now_ms: int) -> ApprovalState:
        if row["state"] == ApprovalState.REQUIRED and self._ttl_ms is not None:
            if now_ms - row["record"].created_at_ms > self._ttl_ms:
                return ApprovalState.EXPIRED
        return row["state"]

    def status_of(self, required_id: str, now_ms: int) -> ApprovalState | None:
        """S1 状态（expired 读时求值）；未知 required_id → None。"""
        row = self._rebuild().get(required_id)
        if row is None:
            return None
        return self._evaluated_state(row, now_ms)

    def pending(self, now_ms: int) -> tuple[ApprovalRecord, ...]:
        """未过期挂起队列（created_at 升序——最老在前）。"""
        pending = [
            row["record"]
            for row in self._rebuild().values()
            if self._evaluated_state(row, now_ms) == ApprovalState.REQUIRED
        ]
        return tuple(sorted(pending, key=lambda r: r.created_at_ms))

    def queue_signal(self, now_ms: int) -> dict[str, int | None]:
        """L4 队列年龄信号：挂起数 / 最老年龄 ms / TTL 剩余最小值 ms（无 TTL → None）。"""
        pending = self.pending(now_ms)
        oldest = max((now_ms - r.created_at_ms for r in pending), default=0)
        min_left: int | None = None
        if self._ttl_ms is not None and pending:
            min_left = min(
                self._ttl_ms - (now_ms - r.created_at_ms) for r in pending
            )
        return {"pending": len(pending), "oldest_age_ms": oldest, "min_ttl_left_ms": min_left}

    def is_grant_live(self, granted_id: str) -> bool:
        """grant_lookup 背书（PEP approval_ref 校验）：granted_id 存在且状态=granted
        （consumed/revoked/denied 即失效——一次性消费的状态机落点）。"""
        for row in self._rebuild().values():
            if row["granted_id"] == granted_id:
                return row["state"] == ApprovalState.GRANTED
        return False

    def gaps(self) -> tuple[str, ...]:
        """批准后崩溃缺口（D3）：granted 且无带该 granted_id 的 approval_ref 事件。"""
        rows = self._rebuild()
        consumed_or_refed: set[str] = set()
        for ev in self._query.ordered_events():
            if ev.approval_ref is not None:
                consumed_or_refed.add(ev.approval_ref.granted_id)
        return tuple(
            rid for rid, row in rows.items()
            if row["state"] == ApprovalState.GRANTED
            and row["granted_id"] not in consumed_or_refed
        )
