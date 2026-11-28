"""RetrospectIndex：回溯索引（L2，初设组件清单行；批次 F2 实装）。

- 因果链邻接：causal_parent_hlc 边的上下游遍历（不变量 6：因果直接前驱唯一
  ——上游=祖先链walk、下游=反向边展开）；
- provenance 解析：投影器登记句柄 → 索引解析为事件集（§8.1：信号登记
  provenance 句柄、索引解析为事件依据）；
- 投影查询：按 writer/时间/类型（§1.4 回溯的查询底座）；
- 只读契约：index 重建自 QueryService 全序（不自建第二套读路径——D7 同款
  纪律）；缓存一次构建+显式 rebuild 刷新（阶段 0 形态：staleness 由调用方
  管控，读时新鲜语义由 QueryService 保证、index 为其上的加速视图）。

键约定：事件键=（writer_id, seq）二元组（OrderKey 的人类可读投影；
HLC 不含 writer_id、跨 writer 理论可撞——因果边解析按 HLC 匹配首个命中，
撞车场景由 OrderKey 全序兜底——测试不构造撞车）。
"""

from __future__ import annotations

from dataclasses import dataclass

from harness.protocol.event import Event


@dataclass(frozen=True)
class EventKey:
    """事件键（writer_id, seq）——回溯面的人类可读坐标。"""

    writer_id: str
    seq: int


class RetrospectIndex:
    """因果邻接+provenance+投影查询（L2 只读组件）。"""

    def __init__(self, query) -> None:
        self._query = query  # QueryService 兼容：ordered_events()
        self._by_key: dict[EventKey, Event] = {}
        self._by_hlc: dict[tuple[int, int], EventKey] = {}
        self._children: dict[EventKey, list[EventKey]] = {}
        self._provenance: dict[str, tuple[EventKey, ...]] = {}
        self._built = False

    def rebuild(self) -> None:
        """全量重建邻接（新事件到达后显式调用刷新——阶段 0 无增量更新）。"""
        self._by_key.clear()
        self._by_hlc.clear()
        self._children.clear()
        for ev in self._query.ordered_events():
            key = EventKey(ev.writer_id, ev.seq)
            self._by_key[key] = ev
            self._by_hlc.setdefault((ev.hlc.wall_ms, ev.hlc.logical), key)
        for key, ev in self._by_key.items():
            parent = ev.causal_parent_hlc
            if parent is None:
                continue
            parent_key = self._by_hlc.get((parent.wall_ms, parent.logical))
            if parent_key is None:
                continue  # 因果父不在本仓可见范围（跨分片引用容忍——投影读数）
            self._children.setdefault(parent_key, []).append(key)
        self._built = True

    def _ensure(self) -> None:
        if not self._built:
            self.rebuild()

    def _key_of(self, event: Event) -> EventKey:
        return EventKey(event.writer_id, event.seq)

    # --- 因果遍历 ---

    def upstream(self, key: EventKey, *, include_self: bool = False,
                 limit: int | None = None) -> list[Event]:
        """因果祖先链（沿 causal_parent_hlc 向过去 walk；近→远序）。"""
        self._ensure()
        out: list[EventKey] = []
        if include_self:
            out.append(key)
        seen = {key}
        cursor = key
        while True:
            ev = self._by_key.get(cursor)
            if ev is None or ev.causal_parent_hlc is None:
                break
            parent_key = self._by_hlc.get((ev.causal_parent_hlc.wall_ms,
                                           ev.causal_parent_hlc.logical))
            if parent_key is None or parent_key in seen:
                break
            out.append(parent_key)
            seen.add(parent_key)
            cursor = parent_key
            if limit is not None and len(out) >= limit:
                break
        return [self._by_key[k] for k in out if k in self._by_key]

    def downstream(self, key: EventKey, *, include_self: bool = False,
                   limit: int | None = None) -> list[Event]:
        """因果后代（反向边 BFS 展开；深度优先序=注册序）。"""
        self._ensure()
        out: list[EventKey] = []
        if include_self:
            out.append(key)
        frontier = [key]
        seen = {key}
        while frontier and (limit is None or len(out) < limit):
            current = frontier.pop(0)
            for child in self._children.get(current, []):
                if child in seen:
                    continue
                out.append(child)
                seen.add(child)
                frontier.append(child)
                if limit is not None and len(out) >= limit:
                    break
        return [self._by_key[k] for k in out if k in self._by_key]

    # --- provenance（投影器登记/解析）---

    def register_provenance(self, handle: str,
                            keys: list[EventKey]) -> None:
        """投影器登记句柄 → 事件键集（§8.1：信号登记 provenance）。"""
        if not handle:
            msg = "provenance 句柄不得为空"
            raise ValueError(msg)
        self._ensure()
        for key in keys:
            if key not in self._by_key:
                msg = f"provenance {handle!r} 引用未知事件 {key!r}"
                raise ValueError(msg)
        self._provenance[handle] = tuple(keys)

    def resolve_provenance(self, handle: str) -> list[Event]:
        """句柄 → 事件集（依据集回溯：下钻到事件依据——禁止无据之数）。"""
        self._ensure()
        keys = self._provenance.get(handle)
        if keys is None:
            msg = f"未登记的 provenance 句柄: {handle!r}"
            raise ValueError(msg)
        return [self._by_key[k] for k in keys]

    # --- 投影查询 ---

    def by_writer(self, writer_id: str) -> list[Event]:
        self._ensure()
        return [ev for k, ev in self._by_key.items() if k.writer_id == writer_id]

    def by_type(self, event_type: str) -> list[Event]:
        self._ensure()
        return [ev for ev in self._by_key.values() if ev.event_type == event_type]

    def by_time_range(self, start_ms: int, end_ms: int) -> list[Event]:
        """HLC wall 范围查询（闭区间；全序序）。"""
        self._ensure()
        return [ev for key, ev in self._by_key.items()
                if start_ms <= ev.hlc.wall_ms <= end_ms]
