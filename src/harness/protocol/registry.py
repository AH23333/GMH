"""事件类型注册表（L0 唯一真源，蓝图 §6 草案）。

号段：0xxx 路由 / 1xxx 压缩 / 2xxx 警告与阻断 / 3xxx 审计 / 4xxx 运行时 / 9xxx 用户自定义。
封闭词表纪律（R1）：新 event_type 先登记再使用；文档只登记名字，语义细节以本表为准。
"""

from dataclasses import dataclass
from typing import Literal

type EventKind = Literal["deterministic", "generated"]


@dataclass(frozen=True)
class EventTypeSpec:
    code: int
    name: str
    kind: EventKind
    description: str


_SPECS: tuple[EventTypeSpec, ...] = (
    EventTypeSpec(1, "route_decision", "deterministic", "常规路由"),
    EventTypeSpec(2, "assemble_select", "deterministic", "装配选择落盘（P1 的载体）"),
    EventTypeSpec(
        3, "intermediary_judgment", "generated",
        "中介对汇报的处理判断（生成型）；payload 带 suspect: 0|1，每份汇报必落一条（v5.4.3）",
    ),
    EventTypeSpec(1001, "compression_requested", "deterministic", "压缩申请"),
    EventTypeSpec(1002, "compression_summary", "generated", "压缩摘要"),
    EventTypeSpec(1003, "probe_questions", "generated", "G4 基线题组（R4/B8）"),
    EventTypeSpec(
        2001, "warning_unverified", "deterministic",
        "警告态；payload 带真值表行快照（v5.4.3）",
    ),
    EventTypeSpec(
        2002, "warning_dissent", "deterministic",
        "警告态；payload 带真值表行快照（v5.4.3）",
    ),
    EventTypeSpec(2003, "dissent_observed", "deterministic", "非零观测计数（R8）"),
    EventTypeSpec(
        2004, "blocking_triggered", "deterministic",
        "阻断；payload 带真值表行快照（v5.4.3）",
    ),
    EventTypeSpec(2005, "user_override", "deterministic", "用户覆盖"),
    EventTypeSpec(
        2006, "warning_orphan_result", "deterministic",
        "孤儿工具 result 警告态（P19 落位）",
    ),
    EventTypeSpec(3001, "pep_denied", "deterministic", "审计：PEP 拒绝"),
    EventTypeSpec(
        3002, "approval_required", "deterministic",
        "审计：待批（当刻立即落，v5.1.1 补）",
    ),
    EventTypeSpec(3003, "approval_granted", "deterministic", "审计：批准"),
    EventTypeSpec(3004, "duplicate_detected", "deterministic", "审计：同 uuid 同内容安全去重"),
    EventTypeSpec(3005, "id_conflict", "deterministic", "审计：同 uuid 不同内容，进人工裁决队列"),
    EventTypeSpec(3006, "commit_rejected", "deterministic", "审计：建议 commit 未过确定性校验"),
    EventTypeSpec(4001, "egress_restarted", "deterministic", "运行时：代理重启（R2）"),
    EventTypeSpec(4002, "snapshot_discarded", "deterministic", "运行时：快照丢弃"),
    EventTypeSpec(
        4003, "unit_opened", "deterministic",
        "生命周期：治理单元开启（P15；payload 可带 budget_tokens，v5.4.2）",
    ),
    EventTypeSpec(4004, "unit_closed", "deterministic", "生命周期：治理单元关闭（P15）"),
    EventTypeSpec(
        4005, "batch_started", "deterministic",
        "生命周期：批次开始（payload 可带 budget_tokens，v5.4.2）",
    ),
    EventTypeSpec(4006, "batch_closed", "deterministic", "生命周期：批次结束"),
    EventTypeSpec(4007, "torn_tail_recovered", "deterministic", "崩溃恢复：撕裂尾（走 checked）"),
    EventTypeSpec(
        4008, "tool_call", "generated",
        "模型工具调用；output_kind=tool_call；call_id＝本事件 uuid_v7（v5.4，不引入新 ID 发生器）",
    ),
    EventTypeSpec(
        4009, "tool_result", "deterministic",
        "工具执行结果；call_id 回填同值；结果内容进对象存储、事件行以 output_hash 引用；"
        "孤儿 result → 2006",
    ),
    EventTypeSpec(
        4010, "handoff", "deterministic",
        "委派接线（P20 锚点）：触发 call_id + worker writer_id + 委派视图 input_hash，"
        "由 SubagentRuntime 写入",
    ),
    EventTypeSpec(
        4011, "worker_report", "generated",
        "子 AI 汇报；causal_parent_hlc 携带来源事件，接收方先 observe 再处理；"
        "payload 可带 claims_issue / evidence_verdict——报告者/调查自标（v5.4.3）",
    ),
)

EVENT_TYPES: dict[str, EventTypeSpec] = {spec.name: spec for spec in _SPECS}
EVENT_TYPES_BY_CODE: dict[int, EventTypeSpec] = {spec.code: spec for spec in _SPECS}

DETERMINISTIC_EVENT_TYPES: frozenset[str] = frozenset(
    spec.name for spec in _SPECS if spec.kind == "deterministic"
)
GENERATED_EVENT_TYPES: frozenset[str] = frozenset(
    spec.name for spec in _SPECS if spec.kind == "generated"
)

#: output_kind 封闭枚举（R1 词表纪律；record＝确定型默认：输出即事件记录本身，v5.4.3）
OUTPUT_KINDS: tuple[str, ...] = (
    "text", "tool_call", "tool_result", "summary", "thinking", "record",
)

#: call_id 必有的工具/委派事件（v5.4 配对不变量；handoff 触发 call_id 复用同一配对机制）
CALL_ID_REQUIRED_EVENT_TYPES: frozenset[str] = frozenset({"tool_call", "tool_result", "handoff"})
