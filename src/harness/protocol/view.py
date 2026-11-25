"""ViewObject（L0，P5）：装配视图对象，不含自身 hash 字段。

`input_hash = jcs_sha256_hex(完整对象)` 由 ViewStore 计算（P5 自指悖论裁决）：
`views/<hash>.json` 文件名即身份；装配完成后、调模型前必须先落盘，此后不改写。
thinking_ref 挂事件不挂 refs——装配结构性排除，零过滤器（v5.4）。
"""

from pydantic import BaseModel, ConfigDict

from harness.protocol.canonical import JSONValue
from harness.protocol.refs import ContentRef


class ViewObject(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    refs: list[ContentRef]
    tools_hash: str
    model_params: dict[str, JSONValue]
    prompt_hash: str
    assemble_policy_version: str
