"""PDP 协议 + RuleBasedPDP + AIClassifierPDP（L4，蓝图 §9；架构 6 端口表 PDP 行）。

- PDP 判定输入 `(actor, action, resource, view_ref)`，输出 Decision（封闭词表，
  L0 protocol/decision.py 为唯一真源）；`view_ref` 预留给 owner 读边界解引用
  判定（思考金样本，架构 5.4），阶段 0 不解引用、原样传给实现；
- RuleBasedPDP：JSON 权限表 `policies/permissions.json`（蓝图 §3）；
  规则 = actor / action / resource 三段 fnmatch 通配（fnmatchcase：平台无关，
  Windows 的 fnmatch 大小写折叠会造成跨平台语义漂移），**首个命中即赢**（表序），
  无命中走 `default`（必须显式声明且 ∈ 判定词表，加载即校验：fail-closed
  由表作者保证，缺省声明即拒载）；
- AIClassifierPDP（P9）：分类器经 ModelPort/EgressProxy 调模型（L5 切片接线，
  此处注入 classify 可调用）；超时 / 异常 / 适配器违约（decision_source 不是
  "classifier"）一律回落 fallback（常备 RuleBasedPDP）保守判定：
  `decision_source="classifier"` 不变、`reason_code="pdp-timeout-fallback"`，
  **绝不默认 allow**（fail-closed）；原 fallback 判定结果与 reason 进 notes 留痕；
- 重放路径禁止重跑 classifier（P1）：判定结果一律已落盘为事件，本类只在
  写入时被调用（架构 7.3 统一原则）。
"""

import fnmatch
import json
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from harness.protocol.decision import DECISION_RESULTS, REASON_CODES, Decision

CLASSIFIER_SOURCE = "classifier"
TIMEOUT_FALLBACK_REASON = "pdp-timeout-fallback"


class PDP(Protocol):
    """策略判定点协议（L4；架构 6 端口表）。"""

    def decide(
        self,
        actor: str,
        action: str,
        resource: str,
        view_ref: str | None = None,
    ) -> Decision: ...


@dataclass(frozen=True)
class _Rule:
    """权限表规则行（加载时已校验词表）。"""

    actor: str
    action: str
    resource: str
    result: str
    reason_code: str | None
    notes: str | None


class RuleBasedPDP:
    """JSON 权限表判定（主进程单例，蓝图 §4；依赖 policies/permissions.json）。"""

    def __init__(self, rules_path: Path) -> None:
        self._rules, self._default = self._load(Path(rules_path))

    @staticmethod
    def _load(rules_path: Path) -> tuple[tuple[_Rule, ...], Decision]:
        """加载即校验：结构 / 判定词表 / reason_code 词表 / default 必须显式。"""
        raw = json.loads(rules_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            msg = f"权限表必须是 JSON 对象: {rules_path}"
            raise ValueError(msg)
        default_result = raw.get("default")
        if default_result not in DECISION_RESULTS:
            msg = f"权限表必须显式声明 default ∈ {DECISION_RESULTS}: {rules_path}"
            raise ValueError(msg)
        rules_json = raw.get("rules")
        if not isinstance(rules_json, list):
            msg = f"权限表必须有 rules 数组: {rules_path}"
            raise ValueError(msg)
        rules: list[_Rule] = []
        for item in rules_json:
            if not isinstance(item, dict):
                msg = f"规则必须为对象: {item!r}"
                raise ValueError(msg)
            actor = item.get("actor")
            action = item.get("action")
            resource = item.get("resource")
            result = item.get("result")
            if not all(isinstance(value, str) for value in (actor, action, resource, result)):
                msg = f"规则的 actor/action/resource/result 必须为字符串: {item!r}"
                raise ValueError(msg)
            if result not in DECISION_RESULTS:
                msg = f"未登记的判定结果: {result!r}（词表纪律：先登记后使用）"
                raise ValueError(msg)
            reason_code = item.get("reason_code")
            if reason_code is not None and reason_code not in REASON_CODES:
                msg = f"未登记的 reason_code: {reason_code!r}（词表纪律：先登记后使用）"
                raise ValueError(msg)
            notes = item.get("notes")
            if notes is not None and not isinstance(notes, str):
                msg = f"规则 notes 必须为字符串: {item!r}"
                raise ValueError(msg)
            rules.append(_Rule(actor, action, resource, result, reason_code, notes))
        default = Decision(result=default_result, reason_code=None, decision_source="rule")
        return tuple(rules), default

    def decide(
        self,
        actor: str,
        action: str,
        resource: str,
        view_ref: str | None = None,
    ) -> Decision:
        """表序首个命中即赢；无命中走 default（加载时已校验显式声明）。"""
        for rule in self._rules:
            if (
                fnmatch.fnmatchcase(actor, rule.actor)
                and fnmatch.fnmatchcase(action, rule.action)
                and fnmatch.fnmatchcase(resource, rule.resource)
            ):
                return Decision(
                    result=rule.result,
                    reason_code=rule.reason_code,
                    decision_source="rule",
                    notes=rule.notes,
                )
        return self._default


class AIClassifierPDP:
    """AI 判定适配器（架构 6 端口表：阶段 0 注册，decision_source="classifier"）。

    classify 注入（L5 接 EgressProxy/ModelPort）；超时/故障降级见 P9。
    """

    def __init__(
        self,
        classify: Callable[[str, str, str, str | None], Decision],
        fallback: PDP,
        timeout_s: float,
    ) -> None:
        self._classify = classify
        self._fallback = fallback
        self._timeout_s = timeout_s

    def decide(
        self,
        actor: str,
        action: str,
        resource: str,
        view_ref: str | None = None,
    ) -> Decision:
        try:
            with ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(self._classify, actor, action, resource, view_ref)
                decision = future.result(timeout=self._timeout_s)
        except FutureTimeoutError:
            return self._degrade(actor, action, resource, view_ref, "分类器超时")
        except Exception as err:
            return self._degrade(actor, action, resource, view_ref, f"分类器故障: {err}")
        if not isinstance(decision, Decision):
            return self._degrade(actor, action, resource, view_ref, "分类器返回非 Decision")
        if decision.decision_source != CLASSIFIER_SOURCE:
            return self._degrade(
                actor, action, resource, view_ref, "适配器违约：decision_source 非 classifier"
            )
        return decision

    def _degrade(
        self,
        actor: str,
        action: str,
        resource: str,
        view_ref: str | None,
        cause: str,
    ) -> Decision:
        """P9 降级：回落 fallback 保守判定；绝不默认 allow（fail-closed）。"""
        fallback_decision = self._fallback.decide(actor, action, resource, view_ref)
        notes = f"{cause}，回落保守判定: {fallback_decision.result}"
        if fallback_decision.reason_code is not None:
            notes += f"（原 reason: {fallback_decision.reason_code}）"
        return fallback_decision.model_copy(
            update={
                "decision_source": CLASSIFIER_SOURCE,
                "reason_code": TIMEOUT_FALLBACK_REASON,
                "notes": notes,
            }
        )
