"""AuditBrowser：审计浏览（L7 产品面·批次 F4）。

- 全序键列事件（writer#seq / 类型 / uuid / intent / reason_code / decision_source）；
- 过滤四维：writer_id / event_type / reason_code / decision_source
  （初设 §1.4"看/下钻"：任何行可经 writer#seq 回到分片原行）；
- 只读：消费 QueryService 全序投影，不产事件、不触发 rebuild。
"""

from dataclasses import dataclass

from harness.versioning.query_service import QueryService


@dataclass(frozen=True)
class AuditRow:
    """审计浏览行（键列=writer#seq 人类可读坐标）。"""

    key: str
    event_type: str
    uuid_v7: str
    intent: str
    reason_code: str | None
    decision_source: str | None


class AuditBrowser:
    """全序事件键列 + 过滤（控制面只读查询底座）。"""

    def __init__(self, query: QueryService) -> None:
        self._query = query

    def rows(
        self,
        *,
        writer_id: str | None = None,
        event_type: str | None = None,
        reason_code: str | None = None,
        decision_source: str | None = None,
        limit: int | None = None,
    ) -> list[AuditRow]:
        """按过滤维筛全序事件（limit=截取前 N 行，None=不截）。"""
        out: list[AuditRow] = []
        for event in self._query.ordered_events():
            if writer_id is not None and event.writer_id != writer_id:
                continue
            if event_type is not None and event.event_type != event_type:
                continue
            if reason_code is not None and (
                event.decision is None or event.decision.reason_code != reason_code
            ):
                continue
            if decision_source is not None and event.decision_source != decision_source:
                continue
            out.append(
                AuditRow(
                    key=f"{event.writer_id}#{event.seq}",
                    event_type=event.event_type,
                    uuid_v7=event.uuid_v7,
                    intent=event.intent,
                    reason_code=(
                        event.decision.reason_code if event.decision else None
                    ),
                    decision_source=event.decision_source,
                )
            )
            if limit is not None and len(out) >= limit:
                break
        return out
