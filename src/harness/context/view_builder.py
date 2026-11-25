"""ViewBuilder（L3，蓝图 §9；P5 先落盘后引用 / A3 不变量的构造侧）。

- ViewObject 构造的唯一入口：refs / tools_hash / model_params / prompt_hash /
  assemble_policy_version 五元齐备才成型；
- 构造即经 EWS.persist_view 落盘（views/<input_hash>.json，P5 自指悖论裁决：
  input_hash 由 ViewStore 计算，文件名即身份）——装配完成后、调模型前
  必须先落盘，此后不改写；
- A3：persist_view 逐 ref 在 ContentStore 校验存在 + hash 深校验，
  引用了不存在的对象当场抛（fail-closed）。
"""

from harness.protocol.canonical import JSONValue
from harness.protocol.refs import ContentRef
from harness.protocol.view import ViewObject
from harness.session import SessionContext
from harness.versioning.event_write_service import EventWriteService


class ViewBuilder:
    """ViewObject 构造器（主进程单例；依赖 EWS 的 persist_view 落盘侧）。"""

    def __init__(self, ews: EventWriteService) -> None:
        self._ews = ews

    def build_and_persist(
        self,
        *,
        refs: list[ContentRef],
        tools_hash: str,
        model_params: dict[str, JSONValue],
        prompt_hash: str,
        assemble_policy_version: str,
        session: SessionContext,
    ) -> tuple[ViewObject, str]:
        """构造 ViewObject 并经 EWS.persist_view 落盘；返回 (对象, input_hash)。"""
        vo = ViewObject(
            refs=list(refs),
            tools_hash=tools_hash,
            model_params=dict(model_params),
            prompt_hash=prompt_hash,
            assemble_policy_version=assemble_policy_version,
        )
        input_hash = self._ews.persist_view(vo, session)
        return vo, input_hash
