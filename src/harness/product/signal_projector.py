"""SignalProjector：信号投影器（L7 横切·只读；批次 F3 实装）。

- 信号即投影：每条信号派生自账本事件（QueryService 全序）或显式注入的
  运行态值——禁止无据之数（初设不变量 11）；
- provenance：账本派生信号登记句柄 `sig:{layer}:{id}` 进 RetrospectIndex
  （依据集=该信号计数所覆盖的事件），下钻=resolve_provenance（F2 接口）；
- 纯运行态信号：verdict_basis=False + provenance=None——不作治理判定依据
  （升格先走 0998 收录→升号链）；
- 投递语义【D16】：阶段 0 拉取式（signals() 按需重算，无推送/订阅）；
- 覆盖范围：L0-L5 账本派生信号（二次 §8.1 清单的已实装子集）；
  L6（egress.jsonl 独立审计流）与 L7（对账尺运行输出）=信号源注册位
  接入（初设 §7 常设位），不在本类账本派生范围。
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any

from harness.versioning.retrospect_index import EventKey


@dataclass(frozen=True)
class Signal:
    """一条派生信号（不可变值对象）。"""

    layer: str
    signal_id: str
    value: Any
    verdict_basis: bool
    provenance_handle: str | None = None
    note: str | None = None


class SignalProjector:
    """信号投影器：账本派生信号 + provenance 登记（拉取式·只读不产事件）。"""

    def __init__(self, query, index) -> None:
        self._query = query  # QueryService：ordered_events()
        self._index = index  # RetrospectIndex：register/resolve provenance

    def signals(self) -> list[Signal]:
        """按需重算全部信号（拉取式；两次调用间事件流不变则结果一致）。"""
        self._index.rebuild()  # provenance 登记前刷新——新事件必须已在索引中
        events = list(self._query.ordered_events())
        out: list[Signal] = []

        # L0：词表计数
        type_counts = Counter(e.event_type for e in events)
        out.append(self._ledger_signal(
            "L0", "vocab-count", dict(sorted(type_counts.items())), events))

        # L0：0998 观测计数 + 升号告警（同 orig_type ≥2）
        misc = [e for e in events if e.event_type == "0998"]
        misc_counts = Counter(
            (e.payload or {}).get("orig_type", "unknown") for e in misc)
        out.append(self._ledger_signal(
            "L0", "misc-captured-count", dict(sorted(misc_counts.items())), misc))
        alerts = {k: v for k, v in misc_counts.items() if v >= 2}
        out.append(Signal(
            layer="L0", signal_id="misc-promotion-alert", value=alerts,
            verdict_basis=True,
            provenance_handle=self._register("L0", "misc-promotion-alert", misc),
            note="升号告警：同型观测 ≥2 必须升号（初设不变量 8）" if alerts else None,
        ))

        # L1：各分片事件数
        shard_counts = Counter(e.writer_id for e in events)
        out.append(self._ledger_signal(
            "L1", "shard-event-counts", dict(sorted(shard_counts.items())), events))

        # L2：全序事件总数
        out.append(self._ledger_signal(
            "L2", "total-events", len(events), events))

        # L3：压缩链计数
        comp_types = ("1001", "1002", "1003", "1004", "1005")
        comp = {t: type_counts.get(t, 0) for t in comp_types}
        out.append(self._ledger_signal(
            "L3", "compression-chain", comp,
            [e for e in events if e.event_type in comp_types]))

        # L4：审批队列（pending = 3002 − 3003 − 3013 − 2005 作废）
        n_required = type_counts.get("3002", 0)
        n_granted = type_counts.get("3003", 0)
        n_denied_appr = type_counts.get("3013", 0)
        n_revoked = type_counts.get("2005", 0)
        pending = max(n_required - n_granted - n_denied_appr - n_revoked, 0)
        appr_events = [e for e in events if e.event_type in (
            "3002", "3003", "3013", "3001")]
        out.append(self._ledger_signal(
            "L4", "approval-queue",
            {"pending": pending, "granted": n_granted,
             "denied_approval": n_denied_appr, "revoked": n_revoked},
            appr_events))
        out.append(self._ledger_signal(
            "L4", "deny-count", type_counts.get("3001", 0),
            [e for e in events if e.event_type == "3001"]))

        # L4：判定分布（allow/deny/approval_required 携带判定的事件）
        verdicts = Counter(
            (e.decision.result if e.decision else "none") for e in events)
        out.append(self._ledger_signal(
            "L4", "decision-distribution", dict(sorted(verdicts.items())), events))

        # L5：预算消耗（0003/0004 payload.usage 聚合【D4】）
        usage = {"in_tokens": 0, "out_tokens": 0, "calls": 0}
        usage_events = []
        for e in events:
            if e.event_type in ("0003", "0004") and e.payload:
                u = e.payload.get("usage")
                if u:
                    usage["in_tokens"] += u.get("in_tokens", 0)
                    usage["out_tokens"] += u.get("out_tokens", 0)
                    usage["calls"] += 1
                    usage_events.append(e)
        out.append(self._ledger_signal(
            "L5", "usage-tokens", usage, usage_events))

        # L5：委派线计数
        del_types = ("4010", "4011", "4013", "4014", "4015", "4016",
                     "4017", "4021", "2007")
        out.append(self._ledger_signal(
            "L5", "delegation-line",
            {t: type_counts.get(t, 0) for t in del_types},
            [e for e in events if e.event_type in del_types]))

        return out

    # --- 内部 ---

    def _register(self, layer: str, signal_id: str,
                  events: list) -> str:
        handle = f"sig:{layer}:{signal_id}"
        self._index.register_provenance(
            handle, [EventKey(e.writer_id, e.seq) for e in events])
        return handle

    def _ledger_signal(self, layer: str, signal_id: str, value: Any,
                       events: list) -> Signal:
        handle = self._register(layer, signal_id, events)
        return Signal(layer=layer, signal_id=signal_id, value=value,
                      verdict_basis=True, provenance_handle=handle)
