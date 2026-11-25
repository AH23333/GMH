"""事件 schema 版本纪律（L0）：CURRENT_VERSION / refuse-newer / weak upcasting。

- 事件带 `schema_version`；读到更高版本诚实报错（refuse-newer）；
- weak upcasting 只用于展示与查询，不参与 hash 校验与去重
  （upcast 补的默认值会改变 canonical bytes——构想 3.2 链校验规则）。
"""

CURRENT_VERSION = 1


class SchemaVersionError(ValueError):
    """schema_version 非法（缺失 / 非整数 / 高于本实现已知版本）。"""


def upcast_line(raw: dict) -> dict:
    """weak schema upcasting：旧版本行补默认值；refuse-newer：更高版本抛错。

    返回原 dict（CURRENT_VERSION == 1 暂无迁移；后续版本在此追加迁移步骤）。
    """
    version = raw.get("schema_version")
    if not isinstance(version, int) or version < 1:
        msg = f"非法 schema_version: {version!r}"
        raise SchemaVersionError(msg)
    if version > CURRENT_VERSION:
        msg = f"schema_version {version} 超出本实现已知的 {CURRENT_VERSION}（refuse-newer）"
        raise SchemaVersionError(msg)
    return raw
