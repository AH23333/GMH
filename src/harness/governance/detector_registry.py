"""DetectorRegistry + 内置检测器（L4，初设"真值表与检测器族"组件行）。

- DetectorRegistry：检测逻辑统一注册位（DM-05/06 挂位）——注册名→检测器 callable，
  重名即拒；run_all 聚合 findings（落账由编排统一执行：2008/2007 均编排●，A7）；
- LoopDetector（2008，二次 §5.4【D3】）：签名=sha256(规范化(工具名+参数))/
  纯文本回合=sha256(输出前 512 字节)；滑动窗口 W=8 回合；同签名 ≥T 次（默认 3）
  → 循环 finding（注记级）；处置链=注记→警告→按策略熔断→关联 3009——
  连续拒绝熔断（D11）是独立触发源，不经签名；
- 转圈检测（liveness）：同一 (writer, 工具, 资源) 窗口内重复且 4009 结果哈希
  无变化 → 计入签名命中（喂入滑动窗口）；
- OrphanDetector（2007）：委派生效态 ∧（worker 死 ∨ 冻结挂起）∧ 无 4011 →
  孤儿 finding；中介死亡由重启后中介收口（G3），批次扫描只发信号不落账。

纯检测组件：只产 findings 不落账——编排（编排●系统账代落）是唯一落账人。
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from harness.protocol.canonical import jcs_bytes, sha256_hex

#: 默认窗口（回合数）与阈值（二次 §5.4【D3】：W=8、T=3）
DEFAULT_WINDOW = 8
DEFAULT_THRESHOLD = 3


def tool_signature(tool_name: str, args: object) -> str:
    """工具回合签名：sha256(规范化(工具名+参数))——jcs 规范化，args 排序由 jcs 保证。"""
    return sha256_hex(jcs_bytes({"tool": tool_name, "args": args}))


def text_signature(output: str | bytes) -> str:
    """纯文本回合签名：sha256(规范化输出前 512 字节)。"""
    raw = output.encode("utf-8") if isinstance(output, str) else output
    return sha256_hex(raw[:512])


@dataclass(frozen=True)
class LoopFinding:
    """2008 循环 finding：签名 + 命中次数（注记级；次数随窗口演化）。"""

    signature: str
    count: int


class LoopDetector:
    """滑动窗口循环检测（W=8/T=3 可配；确定性：纯窗口计数）。"""

    def __init__(self, window: int = DEFAULT_WINDOW, threshold: int = DEFAULT_THRESHOLD) -> None:
        if window < 1 or threshold < 1:
            msg = "window/threshold 必须 ≥1"
            raise ValueError(msg)
        self._window: deque[str] = deque(maxlen=window)
        self._threshold = threshold

    def feed(self, signature: str) -> LoopFinding | None:
        """喂入一个回合签名；该签名窗口内计数 ≥ 阈值 → 返回 finding（注记级观测）。"""
        self._window.append(signature)
        count = self._window.count(signature)
        if count >= self._threshold:
            return LoopFinding(signature=signature, count=count)
        return None

    def feed_tool_round(self, tool_name: str, args: object) -> LoopFinding | None:
        return self.feed(tool_signature(tool_name, args))

    def feed_text_round(self, output: str | bytes) -> LoopFinding | None:
        return self.feed(text_signature(output))


class LivenessTracker:
    """转圈检测：同一 (writer, 工具, 资源) 重复且 4009 结果哈希无变化 → 计入命中。

    资源状态由结果哈希代言（前后 4009 结果哈希相同=状态无变化）。"""

    def __init__(self) -> None:
        self._last: dict[tuple[str, str, str], str] = {}

    def observe(self, writer: str, tool: str, resource: str, result_hash: str) -> bool:
        """返回 True=转圈命中（同三元组重复且结果哈希未变）。"""
        key = (writer, tool, resource)
        previous = self._last.get(key)
        self._last[key] = result_hash
        return previous == result_hash


@dataclass(frozen=True)
class DelegationSnapshot:
    """孤儿检测输入快照（委派状态机 §6.2 的投影读数）。

    status="active" 即生效态；worker_alive=False=进程死；worker_suspended=True=
    冻结挂起；has_report=该委派已出现 4011 汇报。"""

    delegation_id: str
    status: str
    worker_alive: bool
    worker_suspended: bool
    has_report: bool


@dataclass(frozen=True)
class OrphanFinding:
    """2007 孤儿 finding：委派 id（payload 另携挂起/死亡证据——编排落账时组装）。"""

    delegation_id: str


class OrphanDetector:
    """孤儿委派检测（二次 §5.4）：生效 ∧（死 ∨ 挂起）∧ 无 4011。"""

    def scan(self, snapshots: Iterable[DelegationSnapshot]) -> tuple[OrphanFinding, ...]:
        findings = []
        for snap in snapshots:
            dead_or_suspended = (not snap.worker_alive) or snap.worker_suspended
            if snap.status == "active" and dead_or_suspended and not snap.has_report:
                findings.append(OrphanFinding(delegation_id=snap.delegation_id))
        return tuple(findings)


class DetectorRegistry:
    """检测逻辑统一注册位（DM-05/06 挂位）：名→检测器 callable，重名即拒。

    检测器契约：零参 callable，返回 findings 可迭代（自带状态/输入闭包）。
    落账不在本位——编排收集 findings 后统一代落（2008/2007 编排●）。"""

    def __init__(self) -> None:
        self._detectors: dict[str, Callable[[], Iterable[object]]] = {}

    def register(self, name: str, detector: Callable[[], Iterable[object]]) -> None:
        if not name:
            msg = "检测器注册名不得为空"
            raise ValueError(msg)
        if name in self._detectors:
            msg = f"检测器 {name!r} 重名注册（注册位 1:1）"
            raise ValueError(msg)
        self._detectors[name] = detector

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._detectors))

    def run_all(self) -> list[object]:
        """聚合全部检测器 findings（顺序=注册名序，确定性）。"""
        findings: list[object] = []
        for name in self.names():
            findings.extend(self._detectors[name]())
        return findings
