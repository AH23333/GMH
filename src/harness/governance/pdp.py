"""PDP 协议 + RuleBasedPDP + AIClassifierPDP（L4，蓝图 §9；架构 6 端口表 PDP 行）。

- PDP 判定输入 `(actor, action, resource, view_ref)`，输出 Decision（封闭词表，
  L0 protocol/decision.py 为唯一真源）；判定入参按域表映射（评审 §7 接回清单）：
  动作=权限字母、资源=域@路径；`view_ref` 预留给 owner 读边界解引用
  判定（思考金样本，架构 5.4），阶段 0 不解引用、原样传给实现；
- RuleBasedPDP：域表判定（评审 §2 权限码域表）——JSON 权限表
  `policies/permissions.json` 形如 `{"default": allow|deny, "actors":
  {pattern: {域: 字母串}}}`；主体行 fnmatch 通配（fnmatchcase：平台无关，
  Windows 的 fnmatch 大小写折叠会造成跨平台语义漂移），**首个命中即赢**（表序），
  无命中走 `default`（必须显式 ∈ {allow, deny}，加载即校验：域表两值语义，
  approval_required 由滑轨档位产生——P24 拍板位，域表不表达）；
- 加载即校验 fail-closed：段键 ∈ 域名封闭集、段字母 ∈ 权限字母封闭集
  （protocol/domains.py，两张封闭表：新增先登记后使用，未登记即拒载）；
  `all:` 段=用户全域简写，跳字母校验（对账约定）；
- 查询语义：decide(actor, action=字母, resource=域[@路径])——查 actor 域段 ∧
  段内字母；查询域名未登记即 deny（reason_code="no-such-domain"，
  评审 §7"新拒绝原因 无此域"）；段不存在即 deny；阶段 0 路径限定符不实施，
  `@` 后缀仅解析不参与匹配；
- 冻结保留集（评审 §2.1 3009 行）：bind_role_state 注入角色当前态投影
  （3007-3012 末位生效态投影，评审 L84"判定含角色当前态"——两平面分立）；
  frozen 态动作字母按保留集（r,m）置空：非保留字母 deny
  （reason_code="writer-suspended"），保留字母照常查段（历史可读不受影响）；
- segments_of：主体域段快照（{域: 字母串}，未匹配返回 None）——
  3009 置空前快照构造用；decide 与 segments_of 均为只读，可并发；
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

from harness.protocol.decision import Decision
from harness.protocol.domains import (
    DOMAINS,
    FREEZE_RETAINED_LETTERS,
    PERMISSION_LETTERS,
)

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
class _ActorRow:
    """域表主体行（加载时已校验两封闭表）。

    segments 为 {域: 字母集}，raw_segments 保留原字母串（segments_of 快照用）。
    """

    pattern: str
    segments: dict[str, frozenset[str]]
    raw_segments: dict[str, str]


class RuleBasedPDP:
    """域表判定（评审 §2 权限码域表；主进程单例，蓝图 §4）。

    依赖 `policies/permissions.json`（域表形：default + actors 主体行）。
    """

    def __init__(self, rules_path: Path) -> None:
        self._actors, self._default = self._load(Path(rules_path))
        self._role_state: Callable[[str], str] | None = None

    @staticmethod
    def _load(rules_path: Path) -> tuple[tuple[_ActorRow, ...], Decision]:
        """加载即校验：结构 / default 显式两值 / 两封闭表 fail-closed 拒载。"""
        raw = json.loads(rules_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            msg = f"权限表必须是 JSON 对象: {rules_path}"
            raise ValueError(msg)
        default_result = raw.get("default")
        if default_result not in ("allow", "deny"):
            msg = (
                f"权限表必须显式声明 default ∈ {{allow, deny}}（域表两值语义；"
                f"approval_required 由滑轨档位产生——P24 拍板位）: {rules_path}"
            )
            raise ValueError(msg)
        actors_json = raw.get("actors")
        if not isinstance(actors_json, dict):
            msg = f"权限表必须有 actors 对象（域表形态，评审 §2）: {rules_path}"
            raise ValueError(msg)
        actors: list[_ActorRow] = []
        for pattern, segments_json in actors_json.items():
            if not isinstance(pattern, str) or not isinstance(segments_json, dict):
                msg = f"域表主体行必须为 pattern→{{域: 字母串}}: {pattern!r}"
                raise ValueError(msg)
            segments: dict[str, frozenset[str]] = {}
            for domain, letters in segments_json.items():
                if domain not in DOMAINS:
                    msg = (
                        f"未登记的域名: {domain!r}（域名封闭集 fail-closed，"
                        f"评审 §2：新增域先入封闭表，先登记后使用）"
                    )
                    raise ValueError(msg)
                if not isinstance(letters, str):
                    msg = f"域段字母必须为字符串: {domain}: {letters!r}"
                    raise ValueError(msg)
                if domain != "all":  # all: 段=用户全域简写，跳字母校验（对账约定）
                    for letter in letters:
                        if letter not in PERMISSION_LETTERS:
                            msg = (
                                f"未登记的权限字母: {letter!r}（字母封闭集"
                                f" fail-closed，评审 §2：先登记后使用）"
                            )
                            raise ValueError(msg)
                segments[domain] = frozenset(letters)
            actors.append(_ActorRow(pattern, segments, dict(segments_json)))
        default = Decision(result=default_result, reason_code=None, decision_source="rule")
        return tuple(actors), default

    def bind_role_state(self, role_state: Callable[[str], str]) -> None:
        """绑定角色当前态投影（3007-3012 末位生效态，"frozen"/"normal"）。

        bootstrap 装配序：query 构造后回绑（同 bind_audit_sink 模式）。
        """
        self._role_state = role_state

    def segments_of(self, actor: str) -> dict[str, str] | None:
        """匹配主体的域段快照（{域: 字母串}；未匹配返回 None）。

        3009 置空前快照构造用（评审 §2.1：置空前快照入 payload）。
        """
        for row in self._actors:
            if fnmatch.fnmatchcase(actor, row.pattern):
                return dict(row.raw_segments)
        return None

    def decide(
        self,
        actor: str,
        action: str,
        resource: str,
        view_ref: str | None = None,
    ) -> Decision:
        """域段查询：查 actor 域段 ∧ 段内字母（评审 §2 判定映射）。

        查询域名/动作字母未登记即 deny（两封闭表 fail-closed）；
        主体行表序首个命中即赢，无命中走 default（加载时已校验显式声明）。
        """
        domain = resource.split("@", 1)[0]
        if domain not in DOMAINS:
            return Decision(
                result="deny",
                reason_code="no-such-domain",
                decision_source="rule",
                notes=f"查询域名 {domain!r} 未登记（域名封闭集 fail-closed，评审 §2）",
            )
        if action not in PERMISSION_LETTERS:
            return Decision(
                result="deny",
                decision_source="rule",
                notes=f"动作字母 {action!r} 未登记（权限字母封闭集 fail-closed，评审 §2）",
            )
        for row in self._actors:
            if fnmatch.fnmatchcase(actor, row.pattern):
                return self._decide_row(row, actor, action, domain)
        return self._default

    def _decide_row(
        self,
        row: _ActorRow,
        actor: str,
        action: str,
        domain: str,
    ) -> Decision:
        """命中主体行后的段查询；frozen 态先按保留集截断（评审 §2.1 3009）。"""
        role_state = self._role_state
        if role_state is not None and role_state(actor) == "frozen":
            if action not in FREEZE_RETAINED_LETTERS:
                return Decision(
                    result="deny",
                    reason_code="writer-suspended",
                    decision_source="rule",
                    notes="冻结在案：动作字母按保留集（r,m）置空（评审 §2.1 3009）",
                )
        if "all" in row.segments:
            return Decision(result="allow", decision_source="rule")
        segment = row.segments.get(domain)
        if segment is None:
            return Decision(
                result="deny",
                reason_code="no-such-domain",
                decision_source="rule",
                notes=f"主体域表无 {domain!r} 段（评审 §2 判定映射：段不存在即拒）",
            )
        if action in segment:
            return Decision(result="allow", decision_source="rule")
        return Decision(
            result="deny",
            decision_source="rule",
            notes=f"域段 {domain!r} 无动作字母 {action!r}",
        )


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
