"""Decision / 判定来源 / reason_code / 审计事件白名单（L0 唯一真源）。

封闭词表纪律：任何新增字符串值先登记再使用（文档只登记名字，代码常量为准）。
"""

from typing import Literal

from pydantic import BaseModel, ConfigDict, field_validator

#: decision_source 封闭枚举（架构 5.1 Decision 行）
DECISION_SOURCES: tuple[str, ...] = (
    "rule", "mode", "classifier", "hook", "sandbox", "safety", "human",
)

#: PEP/PDP 三元结果；passthrough 仅词表预留位，未启用
DECISION_RESULTS: tuple[str, ...] = ("allow", "deny", "approval_required")
PASSTHROUGH_RESERVED = "passthrough"

#: reason_code 注册表（蓝图 §6；架构 5.3 writer-mismatch 为 v5.2 H3；
#: approval-rejected / invalid-approval-ref 为审批流切片 v5.4.9 登记）
REASON_CODES: tuple[str, ...] = (
    "core-doc-write",
    "cross-capability-boundary",
    "role-mismatch",
    "writer-mismatch",
    "pdp-timeout-fallback",
    "slider-manual-required",
    "unit-not-closed",
    "approval-rejected",
    "invalid-approval-ref",
)

#: 审计事件白名单：append_event_audit 的硬校验范围（构想 2.1；真源在本文件，v5.1.3 R1）
AUDIT_EVENT_TYPES: tuple[str, ...] = (
    "pep_denied",
    "approval_required",
    "approval_granted",
    "duplicate_detected",
    "id_conflict",
    "commit_rejected",
)

#: 审计专属分片 writer（LF-02）：审计事件全部落 events/_audit.jsonl——
#: 被治理者（会话 writer）分片永远不含针对自己的审计记录（构想第四章
#: "审计事件不可被用户覆盖或删除"的结构性隔离落地）。
AUDIT_WRITER_ID = "_audit"


class Decision(BaseModel):
    """PEP/PDP 判定结果值对象（架构 5.1）。"""

    model_config = ConfigDict(extra="forbid", frozen=True)

    result: Literal["allow", "deny", "approval_required"]
    reason_code: str | None = None
    decision_source: str
    notes: str | None = None

    @field_validator("decision_source")
    @classmethod
    def _check_source(cls, value: str) -> str:
        if value not in DECISION_SOURCES:
            msg = f"未登记的 decision_source: {value!r}（词表纪律：先登记后使用）"
            raise ValueError(msg)
        return value

    @field_validator("reason_code")
    @classmethod
    def _check_reason(cls, value: str | None) -> str | None:
        if value is not None and value not in REASON_CODES:
            msg = f"未登记的 reason_code: {value!r}（词表纪律：先登记后使用）"
            raise ValueError(msg)
        return value
