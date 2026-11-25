"""HLC 混合逻辑时钟值对象（L0）。

比较即元组序：`(wall_ms, logical)`。
JSON 持久化形态为对象 `{"wall_ms":…,"logical":…}`（P2：钉对象形，非字符串，
否则两实现各选一种 → JCS hash 不一致 → 链校验跨实现失效）。
"""

from dataclasses import dataclass


@dataclass(frozen=True, order=True)
class HLC:
    wall_ms: int
    logical: int

    def to_json_dict(self) -> dict[str, int]:
        return {"wall_ms": self.wall_ms, "logical": self.logical}
