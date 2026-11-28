"""MetricsRecorder：纯运行态观察表落盘（D30·批次 F4）。

- 行落盘 `.harness/observations/metrics.jsonl`（JSONL 行 {ts, metric, value, unit}，
  追加+fsync——与事件分片同耐久纪律）；
- 纯运行态：不作治理判定依据（不变量 11）；任一指标升格为判定依据前
  先走 0998 收录→升号链（不变量 8）；
- 账本外文件：不参与重放重建、无 hash 链（与账本派生信号切开）。
"""

import json
import os
import time
from pathlib import Path

from harness.protocol.canonical import JSONValue

ROW_FILENAME = "metrics.jsonl"


class MetricsRecorder:
    """观察表行记录器（构造注入 observations 目录——.harness/observations/）。"""

    def __init__(self, observations_dir: Path) -> None:
        self._dir = Path(observations_dir)
        self._path = self._dir / ROW_FILENAME

    def record(
        self,
        metric: str,
        value: JSONValue,
        *,
        unit: str | None = None,
        ts_ms: int | None = None,
    ) -> None:
        """追加一行观察记录（ts 缺省=墙钟毫秒）。"""
        if not metric:
            msg = "metric 名不得为空"
            raise ValueError(msg)
        row: dict[str, JSONValue] = {
            "ts": ts_ms if ts_ms is not None else time.time_ns() // 1_000_000,
            "metric": metric,
            "value": value,
            "unit": unit,
        }
        self._dir.mkdir(parents=True, exist_ok=True)
        with open(self._path, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def rows(self) -> list[dict[str, JSONValue]]:
        """读回全部行（无文件=空清单，不抛——空也是事实）。"""
        if not self._path.exists():
            return []
        lines = self._path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line]
