"""Router：输入归属角色的确定性判定（L4，初设组件清单行；产者欠项 DM-07 挂位）。

- 职责（评审 0001 行）：输入归属角色的路由判定账（路由规则确定性执行）——
  路由决策=0001（●×4：各角色 checked 自落各自分片）；
- 规则形态（DM-07 欠项挂位）：阶段 0=fnmatch 键匹配（与 RuleBasedPDP 的
  fnmatchcase 先例同款）——规则表显式注入、顺序首匹配、无命中落 default；
  规则 DSL（按输入内容/来源分类）触发后按新协议定义，不在此臆造；
- 确定性：同键必同目标（纯 fnmatchcase，零时钟零随机）；
- 落账：decide() 经 EWS checked 路径落 0001（payload 记 key/target/命中规则），
  落账人=当前会话 writer（归属矩阵 ●×4=各角色自落各自分片，A7 路由）；
  路由决策账与路由结果同源（构造保证）——落账被 PEP 拒时路由结果视为未决。
"""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase

import uuid_utils

from harness.protocol.event import EventDraft
from harness.session import SessionContext
from harness.versioning.event_write_service import EventWriteService

C_ROUTE_DECISION = "0001"  # wire 编号串（route_decision）


@dataclass(frozen=True)
class RouteRule:
    """路由规则行：fnmatch 键模式 → 目标 writer（顺序首匹配）。"""

    pattern: str
    target: str


class Router:
    """输入归属角色判定器（L4 组件；DM-07 挂位=规则 DSL 形态欠位）。"""

    def __init__(
        self,
        rules: tuple[RouteRule, ...],
        default: str,
        ews: EventWriteService,
    ) -> None:
        if not default:
            msg = "Router default 目标不得为空"
            raise ValueError(msg)
        for rule in rules:
            if not rule.pattern or not rule.target:
                msg = "RouteRule pattern/target 不得为空"
                raise ValueError(msg)
        self._rules = tuple(rules)
        self._default = default
        self._ews = ews

    def decide(self, key: str, session: SessionContext) -> str:
        """确定性路由：返回目标 writer 并落 0001 账（checked，actor 自落）。

        键形态由调用方约定（阶段 0=字符串路由键）；命中规则=顺序首个
        fnmatchcase 命中，否则 default。同键同果（确定性执行）。"""
        matched = self._default
        matched_rule = "default"
        for rule in self._rules:
            if fnmatchcase(key, rule.pattern):
                matched = rule.target
                matched_rule = rule.pattern
                break
        draft = EventDraft(
            event_type=C_ROUTE_DECISION,
            writer_id=session.writer_id,
            uuid_v7=str(uuid_utils.uuid7()),
            intent=f"route {key} -> {matched}",
            payload={"key": key, "target": matched, "matched_rule": matched_rule},
        )
        self._ews.append_event_checked(draft, session)
        return matched
