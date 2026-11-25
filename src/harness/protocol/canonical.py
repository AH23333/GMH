"""RFC 8785 JCS 规范化 + SHA-256（协议层唯一 hash 入口）。

- `jcs_bytes`：对象 → JCS canonical bytes（键序按 UTF-16 码元、数字格式、字符串转义固定）；
- `sha256_hex`：bytes → 小写 hex；
- `jcs_sha256_hex`：SHA-256(JCS(obj))——即 `prev_hash = jcs_sha256_hex(前一条事件)` 的定义；
- `loads_strict`：拒绝重复键的 JSON 解析（重复键必须拒绝，不允许静默取后者）；
- `GENESIS_PREV_HASH`：genesis 事件 prev_hash 常量（P4）。
"""

import hashlib
import json
import math
import re
from typing import IO

import rfc8785
import rfc8785._impl as _rfc8785_impl

type JSONScalar = str | float | bool | int | None
type JSONValue = JSONScalar | list[JSONValue] | dict[str, JSONValue]

GENESIS_PREV_HASH = "0" * 64

_HASH64_RE = re.compile(r"^[0-9a-f]{64}$")


def is_hash64(value: str) -> bool:
    """SHA-256 身份判定：64 位小写 hex（引用/文件名共用，防伪造与路径穿越）。"""
    return bool(_HASH64_RE.match(value))

# --- rfc8785 0.1.4 的 -0 缺陷补丁（上游修复前本地兜底，jcs_vectors 闸门证人长期看护）---
# rfc8785 0.1.4 将 -0.0 序列化为 "0"（其源码注释误称 "Python does not distinguish
# between +0 and -0"——Python float 区分 ±0，RFC 8785 Appendix B 要求 -0 → "-0"）。
# 备选轮子 jcs 0.3.0 同样败于此向量（2026-11-25 闸门取证）。补丁判定仅 copysign 一处，
# 上游修复后幂等无害；若上游重构内部导致补丁失效，闸门证人（test_jcs_vectors）会当场 FAIL。

_serialize_float_upstream = _rfc8785_impl._serialize_float


def _serialize_float_patched(f: float, sink: IO[bytes]) -> None:
    if f == 0.0 and math.copysign(1.0, f) < 0:
        sink.write(b"-0")
        return
    _serialize_float_upstream(f, sink)


_rfc8785_impl._serialize_float = _serialize_float_patched


def jcs_bytes(value: JSONValue) -> bytes:
    """对象 → RFC 8785 canonical bytes。"""
    return rfc8785.dumps(value)


def sha256_hex(data: bytes) -> str:
    """bytes → SHA-256 小写 hex。"""
    return hashlib.sha256(data).hexdigest()


def jcs_sha256_hex(value: JSONValue) -> str:
    """SHA-256(JCS(obj))：链式 hash 的唯一形态。"""
    return sha256_hex(jcs_bytes(value))


def loads_strict(text: str) -> JSONValue:
    """解析 JSON 文本；对象键重复即抛 ValueError（不允许静默取后者）。"""

    def _pairs(pairs: list[tuple[str, JSONValue]]) -> dict[str, JSONValue]:
        obj: dict[str, JSONValue] = {}
        for key, value in pairs:
            if key in obj:
                msg = f"重复的 JSON 对象键: {key!r}"
                raise ValueError(msg)
            obj[key] = value
        return obj

    return json.loads(text, object_pairs_hook=_pairs)
