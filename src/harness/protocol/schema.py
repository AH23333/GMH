"""事件 schema 版本纪律（L0）：CURRENT_VERSION / refuse-newer / weak upcasting。

- 事件带 `schema_version`；读到更高版本诚实报错（refuse-newer）；
- weak upcasting 只用于展示与查询，不参与 hash 校验与去重
  （链校验恒用原始行 JCS hash，LF-05——upcast 结果不改写分片字节）；
- v2（批次 A，偏移台账-01/02）：wire event_type=编号串、decision=对象形|null。
"""

from harness.protocol.registry import resolve_event_type

CURRENT_VERSION = 2


class SchemaVersionError(ValueError):
    """schema_version 非法（缺失 / 非整数 / 高于本实现已知版本）。"""


def upcast_line(raw: dict) -> dict:
    """weak schema upcasting：v1 → v2（批次 A 迁移）；refuse-newer：更高版本抛错。

    v1→v2：
    a) event_type 英文名/历史 alias → 词位编号四位补零串（未登记词交由 parse 侧拒）；
    b) decision 字符串形 → None（对象形语义不可从 str 迁移——旧形不携带可判定内容）。
    """
    version = raw.get("schema_version")
    if not isinstance(version, int) or version < 1:
        msg = f"非法 schema_version: {version!r}"
        raise SchemaVersionError(msg)
    if version > CURRENT_VERSION:
        msg = f"schema_version {version} 超出本实现已知的 {CURRENT_VERSION}（refuse-newer）"
        raise SchemaVersionError(msg)
    if version == 1:
        raw = dict(raw)
        et = raw.get("event_type")
        if isinstance(et, str):
            try:
                raw["event_type"] = resolve_event_type(et).code_str
            except KeyError:
                pass
        if isinstance(raw.get("decision"), str):
            raw["decision"] = None
        raw["schema_version"] = CURRENT_VERSION
    return raw
