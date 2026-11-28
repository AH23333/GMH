"""ReceiptRenderer：回执渲染（L7 产品面·批次 F4）。

- 消费面=Receipt/CommitReceipt 的呈现端（初设 §1.4 用户闭环"看"）；
- 纯文本渲染（阶段 0 零新增依赖——rich 升级留位，渲染行结构先钉死）；
- 只读：不装配、不落账、不产事件。
"""

from harness.protocol.receipt import Receipt
from harness.versioning.commit_service import CommitReceipt


class ReceiptRenderer:
    """回执/提交回执 → 稳定文本行（控制面/终端消费）。"""

    @staticmethod
    def render_receipt(receipt: Receipt) -> str:
        """EWS 回执：受影响事件 + 判定行（无判定=audit/放行路径）。"""
        lines = [f"affected: {len(receipt.affected_event_ids)} 事件"]
        lines.extend(f"  event {uuid}" for uuid in receipt.affected_event_ids)
        for decision in receipt.decisions:
            reason = f" reason={decision.reason_code}" if decision.reason_code else ""
            lines.append(f"decision: {decision.result}{reason}")
        if receipt.next_commit_hint:
            lines.append(f"next_commit_hint: {receipt.next_commit_hint}")
        return "\n".join(lines)

    @staticmethod
    def render_commit_receipt(receipt: CommitReceipt) -> str:
        """提交回执：git hash + trailer 锚点 + 覆盖计数（与 CLI commit 输出行一致）。"""
        return "\n".join(
            [
                f"commit: {receipt.commit_hash[:12]}",
                f"锚点: Event-Seq={receipt.event_seq} Event-Uuid={receipt.event_uuid}",
                f"覆盖: {receipt.event_count} 条（全序共 {receipt.total_events}）",
            ]
        )
