"""ViewStore 协议 + FsViewStore（L1，蓝图 §9；P5 自指悖论裁决的落盘侧）。

- `input_hash = jcs_sha256_hex(完整 ViewObject)` 由本 store 计算——ViewObject
  自身不含 hash 字段（P5）；`views/<input_hash>.json` 文件名即身份；
- 落盘内容 = JCS canonical bytes（sha256(文件字节) == input_hash，天然自校验）；
- 先落盘后引用（构想 3.2：装配完成后、调模型前必须先落盘，此后不改写）；
- 幂等：同对象重 put 覆盖同文件——canonical bytes 确定，覆盖无害。
"""

import os
from pathlib import Path
from typing import Protocol

from harness.protocol.canonical import is_hash64, jcs_bytes, loads_strict, sha256_hex
from harness.protocol.view import ViewObject


class ViewHashMismatchError(ValueError):
    """视图文件实际内容与 input_hash 不符（文件被改动）。"""


class ViewStore(Protocol):
    """视图存储协议（L1；实现：本地 views/ 目录，架构 5 接口表）。"""

    def put(self, vo: ViewObject) -> str: ...

    def get(self, input_hash: str) -> ViewObject: ...


class FsViewStore:
    """文件系统视图存储（主进程单例，蓝图 §4；依赖仅 repo_root）。"""

    def __init__(self, repo_root: Path) -> None:
        self._root = Path(repo_root)
        self._views = self._root / "views"

    def view_path(self, input_hash: str) -> Path:
        """input_hash → 视图文件路径（views/<hash>.json）。"""
        if not is_hash64(input_hash):
            msg = f"input_hash 必须为 64 位小写 hex，得到 {input_hash!r}"
            raise ValueError(msg)
        return self._views / f"{input_hash}.json"

    def put(self, vo: ViewObject) -> str:
        """ViewObject → views/<hash>.json（原子幂等），返回 input_hash。"""
        data = jcs_bytes(vo.model_dump(mode="json"))
        input_hash = sha256_hex(data)
        path = self.view_path(input_hash)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.tmp")
        with tmp.open("wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)  # 原子落位
        return input_hash

    def get(self, input_hash: str) -> ViewObject:
        """按 input_hash 读回视图；缺文件或内容不符即抛。"""
        path = self.view_path(input_hash)
        if not path.exists():
            msg = f"视图不存在: {path}"
            raise FileNotFoundError(msg)
        data = path.read_bytes()
        actual = sha256_hex(data)
        if actual != input_hash:
            msg = f"视图内容 hash {actual} 与 {input_hash} 不符（文件被改动？）"
            raise ViewHashMismatchError(msg)
        raw = loads_strict(data.decode("utf-8"))
        if not isinstance(raw, dict):
            msg = "视图文件内容不是 JSON 对象"
            raise ViewHashMismatchError(msg)
        return ViewObject.model_validate(raw)
