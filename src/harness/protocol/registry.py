"""事件类型注册表（L0 唯一真源运行时载体）——57 词，锚定评审 §3.1（含"类"列，R-6）。

机读真源=评审事件表.sidecar.json（D24，tools/export_sidecar.py 导出）；
本表为运行时载体（字面量内嵌，L0 零 IO），test_registry_parity 证人双向对账：
本表 ↔ 侧车逐词一致（改动方向恒为"协议先行、载体随动"，AF-08 运行时侧执行）。

号段（评审 §3 事件图，9+5+8+14+21=57）：0xxx 路由·装配·生成 / 1xxx 压缩 /
2xxx 警告·阻断 / 3xxx 审计 / 4xxx 运行时·委派·生命周期。
wire 形态：event_type=词位编号四位补零串（"0001"；二次 §1.1，施工偏移台账-02）；
英文名为解析期 alias（历史事件兼容）。0003 规范名 generated_output（评审裁定泛化，
旧名 intermediary_judgment 为 alias——批次 A 随动）。
封闭词表纪律（AF-08）：新 event_type 先登记再使用；0998 兜底收录→升号链（§3.1.1）。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

type EventKind = Literal["deterministic", "generated"]
type RoleMark = Literal["●", "○", "—", ""]

#: 归属矩阵五角色（键=侧车/评审 §3.1 列序：普通/中介/子AI/调查/编排）
ROLES: tuple[str, ...] = ("common", "intermediary", "sub", "investigator", "orchestrator")


@dataclass(frozen=True)
class EventTypeSpec:
    """单词条：编号（int+wire 串）/中英文名/类/归属矩阵行/落账域（明文处登记）。"""

    code: int
    code_str: str
    en: str
    zh: str
    kind: EventKind
    attribution: dict[str, str]
    audit_domain: str | None = None


_SPECS: tuple[EventTypeSpec, ...] = (
    EventTypeSpec(code=1, code_str="0001", en="route_decision", zh="路由决策", kind="deterministic", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": ""}, audit_domain=None),
    EventTypeSpec(code=2, code_str="0002", en="assemble_select", zh="装配选择落账", kind="deterministic", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": ""}, audit_domain=None),
    EventTypeSpec(code=3, code_str="0003", en="generated_output", zh="生成型输出", kind="generated", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": ""}, audit_domain=None),
    EventTypeSpec(code=4, code_str="0004", en="model_call_failed", zh="调用失败", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=5, code_str="0005", en="model_call_empty", zh="空响应记录", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=6, code_str="0006", en="schedule_created", zh="定时计划收录", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=7, code_str="0007", en="schedule_cancelled", zh="定时计划取消", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=8, code_str="0008", en="schedule_triggered", zh="定时计划触发", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=1001, code_str="1001", en="compression_requested", zh="压缩申请", kind="deterministic", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": ""}, audit_domain=None),
    EventTypeSpec(code=1002, code_str="1002", en="compression_summary", zh="压缩执行", kind="generated", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": ""}, audit_domain=None),
    EventTypeSpec(code=1003, code_str="1003", en="probe_questions", zh="基线题组", kind="generated", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": ""}, audit_domain=None),
    EventTypeSpec(code=1004, code_str="1004", en="compression_probe_score", zh="压缩评分", kind="deterministic", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": ""}, audit_domain=None),
    EventTypeSpec(code=1005, code_str="1005", en="compression_rollback", zh="压缩回滚", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=2001, code_str="2001", en="warning_unverified", zh="未证实警告", kind="deterministic", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": ""}, audit_domain=None),
    EventTypeSpec(code=2002, code_str="2002", en="warning_dissent", zh="分歧警告", kind="deterministic", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": ""}, audit_domain=None),
    EventTypeSpec(code=2003, code_str="2003", en="dissent_observed", zh="分歧观测", kind="deterministic", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": ""}, audit_domain=None),
    EventTypeSpec(code=2004, code_str="2004", en="blocking_triggered", zh="阻断触发", kind="deterministic", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": ""}, audit_domain=None),
    EventTypeSpec(code=2005, code_str="2005", en="user_override", zh="用户覆盖", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=2006, code_str="2006", en="warning_orphan_result", zh="孤儿工具结果", kind="deterministic", attribution={"common": "—", "intermediary": "●", "sub": "—", "investigator": "—", "orchestrator": "—"}, audit_domain=None),
    EventTypeSpec(code=2007, code_str="2007", en="warning_orphan_handoff", zh="孤儿委派", kind="deterministic", attribution={"common": "—", "intermediary": "●", "sub": "○", "investigator": "○", "orchestrator": "—"}, audit_domain=None),
    EventTypeSpec(code=2008, code_str="2008", en="loop_detected", zh="循环介入", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=3001, code_str="3001", en="pep_denied", zh="拒绝", kind="deterministic", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": ""}, audit_domain=None),
    EventTypeSpec(code=3002, code_str="3002", en="approval_required", zh="需批准", kind="deterministic", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": ""}, audit_domain=None),
    EventTypeSpec(code=3003, code_str="3003", en="approval_granted", zh="已批准", kind="deterministic", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": ""}, audit_domain=None),
    EventTypeSpec(code=3004, code_str="3004", en="duplicate_detected", zh="重复检测", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=3005, code_str="3005", en="id_conflict", zh="标识冲突", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=3006, code_str="3006", en="commit_rejected", zh="提交拒绝", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "—", "investigator": "—", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=3007, code_str="3007", en="permission_promote", zh="晋升", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "—", "investigator": "—", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=3008, code_str="3008", en="permission_demote", zh="降职", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "—", "investigator": "—", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=3009, code_str="3009", en="role_freeze", zh="冻结", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=3010, code_str="3010", en="role_unfreeze", zh="解冻", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=3011, code_str="3011", en="permission_grant", zh="授予", kind="deterministic", attribution={"common": "—", "intermediary": "○", "sub": "○", "investigator": "—", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=3012, code_str="3012", en="permission_revoke", zh="授权收回", kind="deterministic", attribution={"common": "—", "intermediary": "○", "sub": "○", "investigator": "—", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=3013, code_str="3013", en="approval_denied", zh="审批拒绝", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=4001, code_str="4001", en="egress_restarted", zh="代理重启", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=4002, code_str="4002", en="snapshot_discarded", zh="快照丢弃", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=4003, code_str="4003", en="unit_opened", zh="单元开启", kind="deterministic", attribution={"common": "○", "intermediary": "●", "sub": "—", "investigator": "—", "orchestrator": "—"}, audit_domain=None),
    EventTypeSpec(code=4004, code_str="4004", en="unit_closed", zh="单元关闭", kind="deterministic", attribution={"common": "○", "intermediary": "●", "sub": "—", "investigator": "—", "orchestrator": "—"}, audit_domain=None),
    EventTypeSpec(code=4005, code_str="4005", en="batch_started", zh="批次开启", kind="deterministic", attribution={"common": "○", "intermediary": "●", "sub": "—", "investigator": "—", "orchestrator": "—"}, audit_domain=None),
    EventTypeSpec(code=4006, code_str="4006", en="batch_closed", zh="批次关闭", kind="deterministic", attribution={"common": "○", "intermediary": "●", "sub": "—", "investigator": "—", "orchestrator": "—"}, audit_domain=None),
    EventTypeSpec(code=4007, code_str="4007", en="torn_tail_recovered", zh="撕裂尾恢复", kind="deterministic", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": "—"}, audit_domain=None),
    EventTypeSpec(code=4008, code_str="4008", en="tool_call", zh="工具调用", kind="generated", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": ""}, audit_domain=None),
    EventTypeSpec(code=4009, code_str="4009", en="tool_result", zh="工具结果", kind="deterministic", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": ""}, audit_domain=None),
    EventTypeSpec(code=4010, code_str="4010", en="handoff", zh="委派", kind="deterministic", attribution={"common": "—", "intermediary": "●", "sub": "○", "investigator": "○", "orchestrator": "—"}, audit_domain="task"),
    EventTypeSpec(code=4011, code_str="4011", en="worker_report", zh="汇报", kind="generated", attribution={"common": "—", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": "—"}, audit_domain="task"),
    EventTypeSpec(code=4012, code_str="4012", en="worker_context_selected", zh="首视图固化", kind="deterministic", attribution={"common": "—", "intermediary": "—", "sub": "●", "investigator": "●", "orchestrator": "—"}, audit_domain="task"),
    EventTypeSpec(code=4013, code_str="4013", en="handoff_amended", zh="委派修订", kind="deterministic", attribution={"common": "—", "intermediary": "●", "sub": "○", "investigator": "—", "orchestrator": "—"}, audit_domain="task"),
    EventTypeSpec(code=4014, code_str="4014", en="handoff_retracted", zh="委派撤回", kind="deterministic", attribution={"common": "—", "intermediary": "●", "sub": "○", "investigator": "—", "orchestrator": "—"}, audit_domain="task"),
    EventTypeSpec(code=4015, code_str="4015", en="handoff_accepted", zh="委派接受", kind="deterministic", attribution={"common": "—", "intermediary": "○", "sub": "●", "investigator": "●", "orchestrator": "—"}, audit_domain="task"),
    EventTypeSpec(code=4016, code_str="4016", en="worker_paused", zh="暂停", kind="deterministic", attribution={"common": "—", "intermediary": "●", "sub": "○", "investigator": "○", "orchestrator": "—"}, audit_domain="task"),
    EventTypeSpec(code=4017, code_str="4017", en="worker_resumed", zh="恢复", kind="deterministic", attribution={"common": "—", "intermediary": "●", "sub": "○", "investigator": "○", "orchestrator": "—"}, audit_domain="task"),
    EventTypeSpec(code=4018, code_str="4018", en="user_inject", zh="用户介入", kind="deterministic", attribution={"common": "●", "intermediary": "●", "sub": "●", "investigator": "●", "orchestrator": "—"}, audit_domain=None),
    EventTypeSpec(code=4019, code_str="4019", en="anchor_marked", zh="手动锚点", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=4020, code_str="4020", en="agent_restarted", zh="AI会话重启", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=4021, code_str="4021", en="input_requested", zh="请求输入", kind="deterministic", attribution={"common": "—", "intermediary": "●", "sub": "●", "investigator": "—", "orchestrator": "—"}, audit_domain="task"),
    EventTypeSpec(code=998, code_str="0998", en="misc_captured", zh="兜底收录", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
    EventTypeSpec(code=3999, code_str="3999", en="section_adjusted", zh="段落调整", kind="deterministic", attribution={"common": "○", "intermediary": "○", "sub": "○", "investigator": "○", "orchestrator": "●"}, audit_domain=None),
)

#: 0003 批次 A 随动改名（评审 0003 描述列裁定：泛化为 generated_output，旧名 alias 兼容历史事件）
EN_ALIASES: dict[str, str] = {"intermediary_judgment": "generated_output"}

EVENT_TYPES: dict[str, EventTypeSpec] = {spec.en: spec for spec in _SPECS}
EVENT_TYPES_BY_ALIAS: dict[str, EventTypeSpec] = {
    **{alias: EVENT_TYPES[target] for alias, target in EN_ALIASES.items()},
    **EVENT_TYPES,
}
EVENT_TYPES_BY_CODE: dict[int, EventTypeSpec] = {spec.code: spec for spec in _SPECS}
EVENT_TYPES_BY_CODE_STR: dict[str, EventTypeSpec] = {spec.code_str: spec for spec in _SPECS}

#: wire 词位编号全集（event_type 落盘形态=四位补零串；二次 §1.1，偏移台账-02）
EVENT_CODES: frozenset[str] = frozenset(spec.code_str for spec in _SPECS)

DETERMINISTIC_EVENT_TYPES: frozenset[str] = frozenset(
    spec.en for spec in _SPECS if spec.kind == "deterministic"
)
GENERATED_EVENT_TYPES: frozenset[str] = frozenset(
    spec.en for spec in _SPECS if spec.kind == "generated"
)


def resolve_event_type(key: str) -> EventTypeSpec:
    """统一解析键：wire 编号串（"4009"）/规范英文名/历史 alias 三者皆可。

    词表纪律：解析失败=未登记（调用方按 W1 处置→0998 兜底收录）。
    """
    spec = EVENT_TYPES_BY_CODE_STR.get(key) or EVENT_TYPES_BY_ALIAS.get(key)
    if spec is None:
        msg = f"未登记的 event_type: {key!r}（词表纪律：先登记后使用）"
        raise KeyError(msg)
    return spec


def verify_registry() -> None:
    """结构自检（纯内存，无 IO）：号段齐全 9+5+8+14+21=57、编号唯一、生成型基数=5、
    类列↔EventKind 一致、归属矩阵行五角色齐备。加载即校验（AF-08）。"""
    problems: list[str] = []
    if len(_SPECS) != 57:
        problems.append(f"词数={len(_SPECS)}≠57")
    segments = {"0": 9, "1": 5, "2": 8, "3": 14, "4": 21}
    for head, expect in segments.items():
        got = sum(1 for s in _SPECS if s.code_str.startswith(head))
        if got != expect:
            problems.append(f"号段 {head}xxx={got}≠{expect}")
    codes = [s.code for s in _SPECS]
    if len(codes) != len(set(codes)):
        problems.append("编号重复")
    gen = [s for s in _SPECS if s.kind == "generated"]
    if len(gen) != 5 or {s.code_str for s in gen} != {"0003", "1002", "1003", "4008", "4011"}:
        problems.append("生成型基数/集合异常（N4 派生集）")
    for s in _SPECS:
        if set(s.attribution) != set(ROLES):
            problems.append(f"{s.code_str} 归属行角色键残缺")
    if problems:
        raise ValueError("registry 自检失败：" + "；".join(problems))


verify_registry()


#: output_kind 封闭枚举（R1 词表纪律；record＝确定型默认：输出即事件记录本身，v5.4.3）
OUTPUT_KINDS: tuple[str, ...] = (
    "text", "tool_call", "tool_result", "summary", "thinking", "record",
)

#: call_id 必有的工具/委派事件（v5.4 配对不变量；handoff 触发 call_id 复用同一配对机制）
CALL_ID_REQUIRED_EVENT_TYPES: frozenset[str] = frozenset({"tool_call", "tool_result", "handoff"})
