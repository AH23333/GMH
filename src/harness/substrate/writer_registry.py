"""WriterRegistry：writer_id → 分片路径 → 权限域（L1，架构 5 写入者注册表）。

- 1:1 且 Harness 侧不可变：同 writer_id 重注册仅幂等接受同一规格，换规格即拒；
- 分片路径钉死约定 `events/<writer_id>.jsonl`（架构 5：writer_id → 分片路径）；
  约定与 JsonlEventStore 共用 validate_writer_id / shard_relpath，防两处漂移；
- writer_id 形态校验：禁 `/`、`\\`、空白与 `..` 前缀——注册表与分片路径都吃
  外部字符串，路径穿越必须在入口拦（深防：EventStore 侧同规则二次校验）。
"""

import re
from dataclasses import dataclass

#: writer_id 词形：字母数字开头，仅 `A-Za-z0-9._-`，长度 1–128
WRITER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def validate_writer_id(writer_id: str) -> None:
    """writer_id 形态校验（非法即抛 ValueError；防路径穿越）。"""
    if not WRITER_ID_RE.match(writer_id):
        msg = f"非法 writer_id: {writer_id!r}（仅字母数字与 ._-，且以字母数字开头）"
        raise ValueError(msg)


def shard_relpath(writer_id: str) -> str:
    """分片路径约定：`events/<writer_id>.jsonl`（相对内容仓根）。"""
    return f"events/{writer_id}.jsonl"


@dataclass(frozen=True)
class WriterSpec:
    """写入者规格（架构 5 注册表行：writer_id / 分片路径 / 权限域）。"""

    writer_id: str
    shard_path: str
    permission_domain: str


class WriterRegistry:
    """writer_id → WriterSpec，1:1 且不可变（主进程单例，蓝图 §4）。"""

    def __init__(self) -> None:
        self._specs: dict[str, WriterSpec] = {}

    def register(self, spec: WriterSpec) -> None:
        """注册写入者；同规格幂等，换规格即拒（不可变）。"""
        validate_writer_id(spec.writer_id)
        if not spec.permission_domain:
            msg = f"writer {spec.writer_id!r} 的 permission_domain 不得为空"
            raise ValueError(msg)
        expected = shard_relpath(spec.writer_id)
        if spec.shard_path != expected:
            msg = f"分片路径必须等于约定 {expected!r}，得到 {spec.shard_path!r}"
            raise ValueError(msg)
        existing = self._specs.get(spec.writer_id)
        if existing is not None:
            if existing == spec:
                return
            msg = f"writer {spec.writer_id!r} 已注册且规格不可变（1:1，架构 5）"
            raise ValueError(msg)
        self._specs[spec.writer_id] = spec

    def get(self, writer_id: str) -> WriterSpec:
        """查写入者规格；未注册抛 KeyError。"""
        try:
            return self._specs[writer_id]
        except KeyError:
            msg = f"未注册的 writer: {writer_id!r}"
            raise KeyError(msg) from None

    def has(self, writer_id: str) -> bool:
        return writer_id in self._specs

    def writer_ids(self) -> tuple[str, ...]:
        """已注册 writer_id 快照（确定性序：按 id 排序）。"""
        return tuple(sorted(self._specs))
