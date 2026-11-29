"""Decision / 判定来源 / reason_code / 审计事件白名单（L0 唯一真源）。

封闭词表纪律（AF-08）：任何新增字符串值先登记再使用。
reason_code 以协议名为准（D9），全集=二次设计 §5.1 迁移表（批次 A 对齐）：
  writer-mismatch / invalid-approval-ref / pdp-timeout-fallback / no-such-domain /
  budget-exhausted（A1 登记）/ writer-suspended（A1 登记）
  + 旧前瞻位 core-doc-write、cross-capability-boundary、slider-manual-required。
批次 A 迁移注记：
  role-mismatch → no-such-domain（改名随动，映射随 A 登记）；
  approval-rejected 移除——否决=3013 approval_denied 独立词位（A6），不再以 reason 落 3001；
  unit-not-closed 移除（协议未登记；关闭校验失败经 3006 findings 承载）。

AUDIT_EVENT_TYPES=审计出口（W3）承载词位集（A2 扩容，27 词=编排列 24 ∪ {3001-3003}）：
  3001-3003 角色自落（actor 分片，A7 迁移）；3004-3013 治理/审计词（_audit 保留分片）；
  系统观测词 14 → orchestrator 分片。物理分落由写入服务 W3 按本集+词位执行（四次 §3.7）。
派生纪律（2026-11-29 批次①，交接 item 21①）：本集从 registry 单真源导入期派生
（编排 ● 列 ∪ 角色自落三例外），杜绝 registry/decision 双表漂移——升号漏改一处
编译期无感、运行时才炸（G-G3 教训）；test_audit_whitelist_parity 集合恒等式看护派生正确性。
"""

from typing import Literal

from pydantic import BaseModel, ConfigDict, field_validator

from harness.protocol.registry import EVENT_TYPES

#: decision_source 封闭枚举（二次 §5.1：rule/mode/classifier/hook/sandbox/safety/human）
DECISION_SOURCES: tuple[str, ...] = (
    "rule", "mode", "classifier", "hook", "sandbox", "safety", "human",
)

#: PEP/PDP 三元结果；passthrough 仅词表预留位，未启用
DECISION_RESULTS: tuple[str, ...] = ("allow", "deny", "approval_required")
PASSTHROUGH_RESERVED = "passthrough"

#: reason_code 注册表（协议全集=二次 §5.1 迁移表；顺序=前瞻位/判定链/预算挂起）
REASON_CODES: tuple[str, ...] = (
    # 旧前瞻位（迁移表：触发语义随对应能力实现时按新协议定义或移除）
    "core-doc-write",
    "cross-capability-boundary",
    "slider-manual-required",
    # PEP 判定链（D9 协议名）
    "writer-mismatch",
    "invalid-approval-ref",
    "pdp-timeout-fallback",
    "no-such-domain",
    # 预算/挂起（G2/冻结挂起；A1 登记）
    "budget-exhausted",
    "writer-suspended",
)

#: 审计事件白名单：append_event_audit 的硬校验范围（A2 扩容=24 词）。
#: 三臂路由语义：3001-3003 → actor 分片；3004-3013 → _audit 保留分片；
#: 系统观测词 → orchestrator 分片（评审 §3.1 编排列∪{3001-3003}，W3 执行）。
#: 审计出口三例外：3001-3003 角色自落臂（A7：编排列为空但属审计出口承载词，
#: 物理路由=actor 分片）。派生公式显式并入（A7 裁定）。
_AUDIT_ACTOR_ROUTED: tuple[str, ...] = (
    "pep_denied",
    "approval_required",
    "approval_granted",
)

#: 审计白名单：append_event_audit 的硬校验范围。
#: 从 registry 单真源导入期派生（编排 ● 列）∪ 角色自落三例外——消双表漂移
#: （批次①，交接 item 21①）；三臂路由语义（actor 分片/_audit/orchestrator 分片）
#: 由写入服务 W3 执行（评审 §3.1 编排列 ∪ {3001-3003}，W3 执行）。
AUDIT_EVENT_TYPES: tuple[str, ...] = tuple(
    spec.en
    for spec in EVENT_TYPES.values()
    if spec.attribution["orchestrator"] == "●"
) + _AUDIT_ACTOR_ROUTED

#: 审计专属保留 writer（LF-02/_ 前缀命名空间）：3004-3013 落 events/_audit.jsonl——
#: 被治理者（会话 writer）分片不含治理/审计记录（"审计事件不可被用户覆盖或删除"的结构落地）。
AUDIT_WRITER_ID = "_audit"

#: 系统观测分片 writer（编排主进程）：系统观测词 11 落 events/orchestrator.jsonl
SYSTEM_WRITER_ID = "orchestrator"


class Decision(BaseModel):
    """PEP/PDP 判定结果值对象（二次 §1.1：decision: Decision | null）。"""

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
