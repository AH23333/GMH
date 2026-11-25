"""引用类型：ContentRef / ExternalRef / ApprovalRef / Anchor（L0）。"""

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationInfo, field_validator

#: ContentRef.hash 身份形态：SHA-256 小写 hex（既是内容身份也是存储文件名，
#: 格式必须钉死——非 hex 或带路径分隔符的 hash 都是路径穿越/伪造向量）
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


class ContentRef(BaseModel):
    """内容引用（P16 两轴）。

    kind 管存储形态（text 进 Git / binary 走 CAS），media_type 管内容类别。
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    hash: str
    kind: Literal["text", "binary"]
    media_type: str | None = None

    @field_validator("hash")
    @classmethod
    def _check_hash(cls, value: str) -> str:
        if not _HASH_RE.match(value):
            msg = "hash 必须为 64 位小写 hex（SHA-256，防伪造与路径穿越）"
            raise ValueError(msg)
        return value

    @field_validator("media_type")
    @classmethod
    def _check_media_type(cls, value: str | None, info: ValidationInfo) -> str | None:
        kind = info.data.get("kind")
        if kind == "binary" and not value:
            msg = "binary ContentRef 必带 media_type（P16）"
            raise ValueError(msg)
        if kind == "text" and value is None:
            return "text/plain"
        return value


class ExternalRef(BaseModel):
    """外部引用占位形态（最小形）。

    字段规格未在文档钉死——首次真实使用前必须先登记细化（词表纪律）。
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: str
    value: str


class ApprovalRef(BaseModel):
    """审批引用（P3）：指向 approval_required + approval_granted 两条审计事件（对象形）。"""

    model_config = ConfigDict(extra="forbid", frozen=True)

    required_id: str
    granted_id: str


class Anchor(BaseModel):
    """手动锚点：`(seq, uuid_v7)`，不从 commit hash 派生（构想 3.3）。"""

    model_config = ConfigDict(extra="forbid", frozen=True)

    seq: int
    uuid_v7: str
    note: str | None = None
