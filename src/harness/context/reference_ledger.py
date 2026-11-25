"""ReferenceLedger 协议 + NullLedger（L3，蓝图 §5 文件树；触发条件前不注册）。

- 用途：视图对内容对象的引用计数账本——压缩（Compactor）判定"哪些对象
  已无任何视图引用、可安全清理"的前置数据结构；
- 阶段 0 不注册实例（蓝图钉死）：装配量小、对象全量保留，无 GC 需求；
  Compactor 切片接线时实例化（record 点 = AssembleService 落视图后）；
- Null 语义：record 静默、refcount 恒 0——占位不撒谎（没有账本就说没有，
  不返回假计数）。
"""

from typing import Protocol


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
