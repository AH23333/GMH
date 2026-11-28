"""SandboxPort 协议 + AclSandbox（security 横切；LF-09 挂位·批次 E1 实装）。

- 协议：check(writer_id, action, path) -> bool——fail-closed（未注册 writer/
  未命中规则一律 False）；
- AclSandbox（阶段 0 形态）：**ACL 顶上**——按 writer 的 file 域 scope 路径
  规则（fnmatchcase，与 PDP/Router 同款先例）判定文件访问边界；这不是 OS 级
  沙箱（LF-09 触发后按新协议定义换实装），而是应用层路径白名单闸；
- 规则来源：构造注入（阶段 0 由装配方从域表 file scope 投影），本组件不读
  域表（security={protocol} 依赖红线，L4/L0 之外零 import）；
- action 封闭集：read/write（域表字母 r/w 的 ACL 对偶）。
"""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Protocol

ACTIONS = ("read", "write")


@dataclass(frozen=True)
class AclRule:
    """单条 ACL：writer × action × 路径模式（fnmatchcase）。"""

    writer_id: str
    action: str
    pattern: str


class SandboxPort(Protocol):
    """沙箱端口协议（LF-09 挂位；阶段 0=AclSandbox 顶上）。"""

    def check(self, writer_id: str, action: str, path: str) -> bool: ...


class AclSandbox:
    """ACL 形态沙箱（阶段 0）：路径白名单闸，fail-closed。"""

    def __init__(self, rules: tuple[AclRule, ...]) -> None:
        for rule in rules:
            if rule.action not in ACTIONS:
                msg = f"ACL action 非法: {rule.action!r}（封闭集 read/write）"
                raise ValueError(msg)
            if not rule.pattern or not rule.writer_id:
                msg = "ACL writer/pattern 不得为空"
                raise ValueError(msg)
        self._rules = tuple(rules)

    def check(self, writer_id: str, action: str, path: str) -> bool:
        """fail-closed：无规则/未知 action/未注册 writer 一律 False。"""
        if action not in ACTIONS:
            return False
        allowed = False
        for rule in self._rules:
            if rule.writer_id != writer_id or rule.action != action:
                continue
            if fnmatchcase(path, rule.pattern):
                allowed = True
        return allowed
