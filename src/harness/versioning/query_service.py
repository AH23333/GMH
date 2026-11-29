"""QueryService（L2，只读门面；蓝图 §9）。

- 只读契约：任何方法不落事件、不动文件（与 ReplayService 同款纪律）；
- 门面语义：全序/过滤查询的统一入口，供 L3 装配、L4 治理、L7 渲染复用；
  底层委托 ReplayService（P7 去重 + OrderKey 全序 + 链校验）——不自建
  第二套读路径（与 parse_stored_line 共用解析同款防漂移纪律）；
- 过滤策略属调用方（装配策略版本化在 AssembleService），本类只提供
  通用投影，不做语义筛选；
- 投影原语族（批次②：评审 L84 两平面分立——检测/校验输入一律取自
  L2 派生投影）：fold_pair_state / pending_approvals / frozen_writers
  ——"扫流+HLC 全序+状态折叠"的单点实现，W5 触发器校验与
  validate_session_binding 消费（三处重复归一）。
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

    # --- 投影原语族（批次②；只读零事件，消费方=写入路径校验与会话绑定）---

    def fold_pair_state(
        self,
        open_word: str,
        close_word: str,
        id_key: str,
        *,
        verify_chain: bool = True,
    ) -> dict[str, bool]:
        """开/关词对折叠态（通用投影）：id → 当前是否开启。

        全序流上后写覆盖（append-only，HLC 全序；同 HLC 再按 OrderKey
        决出）——W5 唯一性（"未关闭的同类"）与 validate_session_binding
        （"开启且未关闭"）共用同款折叠语义。
        """
        state: dict[str, bool] = {}
        for event in self.ordered_events(verify_chain=verify_chain):
            if event.event_type not in (open_word, close_word):
                continue
            value = (event.payload or {}).get(id_key)
            if isinstance(value, str) and value:
                state[value] = event.event_type == open_word
        return state

    def pending_approvals(self, *, verify_chain: bool = True) -> tuple[str, ...]:
        """积压审批视图：3002 的 uuid 中无对应 3003/3013（回指键
        approval_required_uuid）的子集——F-F3 信号投影器同款口径。"""
        resolved: set[str] = set()
        for word in ("3003", "3013"):
            for event in self.events_of_type(word, verify_chain=verify_chain):
                ref = (event.payload or {}).get("approval_required_uuid")
                if isinstance(ref, str) and ref:
                    resolved.add(ref)
        return tuple(
            event.uuid_v7
            for event in self.events_of_type("3002", verify_chain=verify_chain)
            if event.uuid_v7 not in resolved
        )

    def frozen_writers(self, *, verify_chain: bool = True) -> frozenset[str]:
        """冻结在案未解除的 writer 集（3009/3010 trail 末位=3009；
        W5 关闭校验"未关闭警告态"的阻断冻结代理判定，评审 §3.1 2004 行
        "阻断触发伴随冻结 3009"）。"""
        frozen: dict[str, bool] = {}
        for event in self.ordered_events(verify_chain=verify_chain):
            if event.event_type not in ("3009", "3010"):
                continue
            target = (event.payload or {}).get("target")
            if isinstance(target, str) and target:
                frozen[target] = event.event_type == "3009"
        return frozenset(
            writer for writer, is_frozen in frozen.items() if is_frozen
        )
