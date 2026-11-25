"""Receipt schema（L0，P12）：L7 渲染器 / G3/G4 观察 / 操作回执三处消费的统一回执。

`next_commit_hint` 在未决问题 11 定案前只填确定性信息（v5.1 已定降级形）。
"""

from pydantic import BaseModel, ConfigDict

from harness.protocol.decision import Decision


class Receipt(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    affected_event_ids: list[str]
    decisions: list[Decision]
    unit_open: bool
    cumulative_counts: dict[str, int]
    next_commit_hint: str
