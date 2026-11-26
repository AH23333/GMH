"""Redactor 协议 + RegexRedactor（L1，蓝图 §9；构想 4.3 脱敏行 / P11）。

- 写入路径前置 secret scan：**结构保持替换**——只换命中片段，行/JSON 结构不破；
  替换形 `REDACTED<rule_id-posN>`（N＝原文起始偏移），**只记规则 ID + 位置，
  不记原文**（构想 4.3：不引入加密暂存，那会多一个真相源）；
- 规则表 `rules/secrets.json`：`rule_id × 正则 × 白名单路径`（gitleaks 完整规则
  为后续触发项，正则起步，架构 2 决策表）；
- 多规则命中：全部在**原文**上扫描；按（起点升序，同起点**长匹配优先**，
  再按规则表顺序）消解，与已接受片段重叠者弃权——规则表应 authored 互不重叠，
  跨规则交叠的残余属阶段 0 已知边界（gitleaks 规则组本身按 secret 类型不相交）；
- 白名单（P11）：按 `rule_id × path` 评估，判定在**事件写入时**按 session 来源
  路径进行，不在对象层；path 归一为 `/` 分隔后 fnmatch 通配。
"""

import fnmatch
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

_RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


@dataclass(frozen=True)
class RedactionFinding:
    """脱敏发现：规则 ID + 原文位置（不记原文，构想 4.3）。"""

    rule_id: str
    position: int


@dataclass(frozen=True)
class RedactionResult:
    """脱敏结果：替换后文本 + 发现列表（按原文位置升序）。"""

    text: str
    findings: tuple[RedactionFinding, ...]


class Redactor(Protocol):
    """脱敏协议（L1；实现：正则规则表，架构 5 接口表）。"""

    def redact(self, text: str, source_path: str | None = None) -> RedactionResult: ...


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    pattern: re.Pattern[str]
    whitelist: tuple[str, ...]


class RegexRedactor:
    """正则规则表脱敏器（主进程单例，蓝图 §4；依赖 rules/secrets.json）。"""

    def __init__(self, rules_path: Path) -> None:
        self._rules = self._load_rules(Path(rules_path))

    @staticmethod
    def _load_rules(rules_path: Path) -> tuple[_Rule, ...]:
        raw = json.loads(rules_path.read_text(encoding="utf-8"))
        rules_json = raw.get("rules") if isinstance(raw, dict) else None
        if not isinstance(rules_json, list):
            msg = f"规则表必须有 rules 数组: {rules_path}"
            raise ValueError(msg)
        rules: list[_Rule] = []
        seen: set[str] = set()
        for item in rules_json:
            if not isinstance(item, dict):
                msg = f"规则必须为对象: {item!r}"
                raise ValueError(msg)
            rule_id = item.get("rule_id")
            pattern = item.get("pattern")
            if not isinstance(rule_id, str) or not _RULE_ID_RE.match(rule_id):
                msg = f"非法 rule_id: {rule_id!r}（仅字母数字与 ._-，≤64 字符）"
                raise ValueError(msg)
            if rule_id in seen:
                msg = f"重复的 rule_id: {rule_id!r}"
                raise ValueError(msg)
            seen.add(rule_id)
            if not isinstance(pattern, str):
                msg = f"规则 {rule_id!r} 缺 pattern"
                raise ValueError(msg)
            try:
                compiled = re.compile(pattern)
            except re.error as err:
                msg = f"规则 {rule_id!r} 正则非法: {err}"
                raise ValueError(msg) from err
            whitelist_json = item.get("whitelist", [])
            if not isinstance(whitelist_json, list) or not all(
                isinstance(p, str) for p in whitelist_json
            ):
                msg = f"规则 {rule_id!r} 的 whitelist 必须为字符串数组"
                raise ValueError(msg)
            rules.append(_Rule(rule_id, compiled, tuple(whitelist_json)))
        return tuple(rules)

    def _whitelisted(self, rule: _Rule, source_path: str | None) -> bool:
        """P11：白名单按 rule_id × path 评估（fnmatchcase 通配；路径归一 `/`
        分隔——LF-10：Windows fnmatch 大小写折叠 = 跨平台漂移，踩坑 012
        与 egress allowlist 同款换 fnmatchcase）。"""
        if source_path is None:
            return False
        normalized = source_path.replace("\\", "/")
        return any(fnmatch.fnmatchcase(normalized, pat) for pat in rule.whitelist)

    def redact(self, text: str, source_path: str | None = None) -> RedactionResult:
        """结构保持替换：只换命中片段；返回 (替换后文本, 发现列表)。"""
        spans: list[tuple[int, int, int, str]] = []
        for rule_index, rule in enumerate(self._rules):
            if self._whitelisted(rule, source_path):
                continue
            for match in rule.pattern.finditer(text):
                if match.start() == match.end():
                    continue  # 空匹配无意义，跳过
                spans.append((match.start(), match.end(), rule_index, rule.rule_id))
        # 同起点长匹配优先（-end），再按规则表顺序；重叠片段弃权（确定性）
        spans.sort(key=lambda s: (s[0], -s[1], s[2]))
        findings: list[RedactionFinding] = []
        cursor = 0  # 已接受片段右边界
        parts: list[str] = []
        for start, end, _rule_index, rule_id in spans:
            if start < cursor:
                continue
            parts.append(text[cursor:start])
            parts.append(f"REDACTED<{rule_id}-pos{start}>")
            findings.append(RedactionFinding(rule_id=rule_id, position=start))
            cursor = end
        parts.append(text[cursor:])
        return RedactionResult(text="".join(parts), findings=tuple(findings))
