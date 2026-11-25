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
