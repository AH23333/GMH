"""ContentStore 协议 + FsContentStore（L1，蓝图 §9；对象布局 objects/ + cas/ 双根）。

- text → `objects/<sha256>`（进 Git）；binary → `cas/<sha256>`（内容仓 gitignore，
  蓝图 §3 / P13）；
- 写入幂等重写覆盖（D6：对象已写、事件未写 → 无害）：临时文件 + `os.replace`
  原子落位——不用"存在即跳过"，否则崩溃留下的半截对象会被永久信任；
- 读取校验内容 hash：对象文件被动过 → 当场报错，不静默返回脏数据。
"""

import os
import tempfile
from pathlib import Path
from typing import Literal, Protocol

from harness.protocol.canonical import sha256_hex
from harness.protocol.refs import ContentRef

type ContentKind = Literal["text", "binary"]


class ObjectHashMismatchError(ValueError):
    """对象文件实际内容与 ContentRef.hash 不符（文件被改动）。"""


class ContentStore(Protocol):
    """内容寻址存储协议（L1；实现：本地文件系统，架构 5 接口表）。"""

    def put(
        self, data: bytes, kind: ContentKind, media_type: str | None = None
    ) -> ContentRef: ...

    def get(self, ref: ContentRef) -> bytes: ...


class FsContentStore:
    """文件系统 CAS（主进程单例，蓝图 §4；依赖仅 repo_root）。

    根布局：`objects/`（text）/ `cas/`（binary），对象文件名即内容 hash。
    """

    def __init__(self, repo_root: Path) -> None:
        self._root = Path(repo_root)
        self._objects = self._root / "objects"
        self._cas = self._root / "cas"

    def object_path(self, ref: ContentRef) -> Path:
        """ContentRef → 对象文件路径（kind 决定根）。"""
        base = self._objects if ref.kind == "text" else self._cas
        return base / ref.hash

    def put(
        self, data: bytes, kind: ContentKind, media_type: str | None = None
    ) -> ContentRef:
        """内容 → 对象文件（幂等重写覆盖，D6），返回 ContentRef。"""
        ref = ContentRef(hash=sha256_hex(data), kind=kind, media_type=media_type)
        path = self.object_path(ref)
        path.parent.mkdir(parents=True, exist_ok=True)
        # LF-13：mkstemp 随机临时名——固定 `.{hash}.tmp` 同 hash 并发写互踩；
        # os.replace 原子落位不变（读者只见完整旧版或完整新版）。
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
        )
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)  # 原子落位：读者只见完整旧版或完整新版
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        return ref

    def get(self, ref: ContentRef) -> bytes:
        """按引用读内容；缺文件或内容与 hash 不符即抛。"""
        path = self.object_path(ref)
        if not path.exists():
            msg = f"对象不存在: {path}"
            raise FileNotFoundError(msg)
        data = path.read_bytes()
        actual = sha256_hex(data)
        if actual != ref.hash:
            msg = f"对象内容 hash {actual} 与引用 {ref.hash} 不符（文件被改动？）"
            raise ObjectHashMismatchError(msg)
        return data
