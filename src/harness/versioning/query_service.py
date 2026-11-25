"""QueryService（L2，只读门面；蓝图 §9）。

- 只读契约：任何方法不落事件、不动文件（与 ReplayService 同款纪律）；
- 门面语义：全序/过滤查询的统一入口，供 L3 装配、L4 治理、L7 渲染复用；
  底层委托 ReplayService（P7 去重 + OrderKey 全序 + 链校验）——不自建
  第二套读路径（与 parse_stored_line 共用解析同款防漂移纪律）；
- 过滤策略属调用方（装配策略版本化在 AssembleService），本类只提供
  通用投影，不做语义筛选。
"""

from harness.protocol.event import Event
from harness.versioning.replay_service import ReplayService


class QueryService:
    """只读查询门面（主进程单例；依赖 ReplayService）。"""

    def __init__(self, replay_service: ReplayService) -> None:
        self._replay = replay_service

    def ordered_events(self, *, verify_chain: bool = True) -> tuple[Event, ...]:
        """P7 去重后的 OrderKey 全序事件（读时新鲜，不缓存）。"""
        return self._replay.replay(verify_chain=verify_chain).events

    def events_of_type(
        self, event_type: str, *, verify_chain: bool = True
    ) -> tuple[Event, ...]:
        """按 event_type 过滤的全序子集。"""
        return tuple(
            event
            for event in self.ordered_events(verify_chain=verify_chain)
            if event.event_type == event_type
        )

    def events_excluding_types(
        self, excluded: tuple[str, ...], *, verify_chain: bool = True
    ) -> tuple[Event, ...]:
        """排除指定 event_type 集合的全序子集（装配候选等场景的通用投影）。"""
        excluded_set = frozenset(excluded)
        return tuple(
            event
            for event in self.ordered_events(verify_chain=verify_chain)
            if event.event_type not in excluded_set
        )
