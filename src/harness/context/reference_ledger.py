"""ReferenceLedger 协议 + NullLedger（L3，蓝图 §5 文件树；触发条件前不注册）。

- 用途：视图对内容对象的引用计数账本——压缩（Compactor）判定"哪些对象
  已无任何视图引用、可安全清理"的前置数据结构；
- 阶段 0 不注册实例（蓝图钉死）：装配量小、对象全量保留，无 GC 需求；
  Compactor 切片接线时实例化（record 点 = AssembleService 落视图后）；
- Null 语义：record 静默、refcount 恒 0——占位不撒谎（没有账本就说没有，
  不返回假计数）。
"""

from typing import Protocol

from harness.substrate.view_store import ViewStore


class ReferenceLedger(Protocol):
    """引用计数账本协议（Compactor 切片接线时实例化）。"""

    def record(self, ref_hash: str, view_input_hash: str) -> None:
        """登记一条"视图引用了对象"（装配落视图后调用）。"""
        ...

    def refcount(self, ref_hash: str) -> int:
        """查询对象当前引用数（0 = 无视图引用，可清理候选）。"""
        ...


class NullLedger:
    """空账本（阶段 0 占位：record 静默、refcount 恒 0）。"""

    def record(self, ref_hash: str, view_input_hash: str) -> None:
        return None

    def refcount(self, ref_hash: str) -> int:
        return 0


# ---------- D② 真实现：ViewReferenceLedger（压缩切片接线）----------


class ViewReferenceLedger:
    """视图引用计数账本真实现（D②：压缩切片接线，二次 §4.1 迁移注兑现）。

    - 引用真源=已落盘 ViewObject 集合（persist_view 先落盘后引用——视图即账）；
      refcount=该 ref 被现存视图引用的次数（**保守计数**：回滚链可能恢复旧视图，
      故按全部现存视图并集计数——对象库永不 GC（二次 §2.2），本账仅作清理候选
      信号不作执行依据）；
    - record()：协议保留但 no-op——写入路径=视图落盘本身（事件流/视图即引用
      真源，无独立账本可漂移）；
    - 与 NullLedger 的差异：refcount 返回真计数（Null 恒 0 不撒谎原则下的
      占位语义——有账本了就返回真值）。
    """

    def __init__(self, view_store: ViewStore) -> None:
        self._view_store = view_store

    def record(self, ref_hash: str, view_input_hash: str) -> None:
        """协议保留：no-op（引用真源=视图落盘本身，见类注）。"""
        return None

    def _all_views(self) -> list[object]:
        """全部现存 ViewObject（view_store 列举能力—— FsViewStore 未提供
        列举接口，此实现从 views/ 目录直读 JSON 兼容形态）。"""
        views = []
        views_dir = self._view_store._root / "views"
        if not views_dir.exists():
            return views
        for path in sorted(views_dir.glob("*.json")):
            try:
                import json as _json

                from harness.protocol.view import ViewObject

                views.append(ViewObject.model_validate(_json.loads(path.read_text(encoding="utf-8"))))
            except Exception:
                continue  # 损坏视图跳过（对账尺族职责）
        return views

    def refcount(self, ref_hash: str) -> int:
        """保守计数：全部现存视图中引用该 ref 的次数并集。"""
        total = 0
        for vo in self._all_views():
            total += sum(1 for ref in vo.refs if ref.hash == ref_hash)
        return total
