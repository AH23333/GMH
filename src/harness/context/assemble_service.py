"""AssembleService（L3，蓝图 §8.2 一次完整模型调用的装配段；P1 决策落盘）。

- 装配序（蓝图 §8.2 时序钉死）：候选事件（QueryService 全序投影）→
  预算筛选（TokenEstimator 唯一尺）→ 逐条渲染为文本行入 ContentStore
  （text 对象，对象先于引用）→ ViewBuilder 构造 + persist_view 先落盘
  （P5/A3）→ assemble_select 事件经 checked 路径落盘（0002 确定型，
  决策先于模型调用，P1）→ 返回 (ViewObject, input_hash)；
- 装配策略 v1（版本化进 ViewObject.assemble_policy_version 与事件 payload）：
  候选 = 全序事件排除 AUDIT_EVENT_TYPES（审计噪声不进上下文）；筛选 =
  尾优先（最新事件先入选）+ 塞满即停（skip-and-stop 不回头）；渲染 =
  `event_type#seq@writer: intent | decision` 单行摘要（payload 可能超长，
  一律不进渲染，走对象引用的事件自身语义由重放承载）；v1 增（批次⑤b
  对话流①）：message 入参非 None 时消息行 `[user] <text>` 置视图尾
  （最新位）、必进（超预算 ValueError 不截断）、事件以余量尾优先填充、
  消息行经 EWS.persist_content 过 Redactor 入库（LF-01 同路径）；
- budget_chars 为正文字符预算：Σ(选中条目估算) ≤ budget；预算装不下
  最新一条 → 空引用列表（合法视图：模型只见 envelope）；
- 确定性：同事件流 + 同预算 + 同配置 → 同 input_hash（A/B 证人看护）；
  uuid7 只进 assemble_select 事件不进 ViewObject，不破坏确定性。
"""

from dataclasses import dataclass

import uuid_utils

from harness.context.token_estimator import TokenEstimator
from harness.context.view_builder import ViewBuilder
from harness.protocol.canonical import sha256_hex
from harness.protocol.decision import AUDIT_EVENT_TYPES
from harness.protocol.event import Event, EventDraft
from harness.protocol.refs import ContentRef
from harness.protocol.registry import resolve_event_type
from harness.protocol.view import ViewObject
from harness.session import SessionContext
from harness.substrate.content_store import ContentStore
from harness.versioning.event_write_service import EventWriteService
from harness.versioning.query_service import QueryService

#: 装配策略版本（策略改动必须换版本串，使 G3/G4 数字同尺可比）
ASSEMBLE_POLICY_VERSION = "assemble-v1-message-2026-11-29"

#: v0 默认：无工具定义 / 无 prompt 模板（裸装配；L5 切片接线时换真值）
DEFAULT_TOOLS_HASH = sha256_hex(b"")
DEFAULT_PROMPT_HASH = sha256_hex(b"")


@dataclass(frozen=True)
class AssembleResult:
    """装配产物：视图 + input_hash + 选中事件坐标 + 正文估算。"""

    view: ViewObject
    input_hash: str
    selected_uuids: tuple[str, ...]
    estimated_chars: int


def render_event(event: Event) -> str:
    """事件 → 单行摘要文本（策略 v0；payload 不进渲染，防超长行破坏 torn tail 语义）。"""
    return f"{event.event_type}#{event.seq}@{event.writer_id}: {event.intent} | {event.decision}"


class AssembleService:
    """预算装配服务（主进程单例；蓝图 §4 实例表）。"""

    def __init__(
        self,
        query_service: QueryService,
        content_store: ContentStore,
        view_builder: ViewBuilder,
        token_estimator: TokenEstimator,
        ews: EventWriteService,
    ) -> None:
        self._query = query_service
        self._content = content_store
        self._view_builder = view_builder
        self._estimator = token_estimator
        self._ews = ews

    def assemble(
        self,
        budget_chars: int,
        session: SessionContext,
        message: str | None = None,
    ) -> AssembleResult:
        """预算装配：候选 → 筛选 → 渲染入对象 → 视图落盘 → 决策落盘。

        策略 v1（对话流①，批次⑤b）：message 非 None 时消息行
        `[user] <text>` 置视图尾（最新位——用户消息回合间到达，评审
        §4 三流①）；消息行必进（对话流一等入口，超预算 ValueError
        不截断不静默丢弃）；事件以余量尾优先填充；消息行经
        EWS.persist_content 入库（写路径过 Redactor，LF-01 同路径）。
        """
        if budget_chars < 0:
            msg = f"budget_chars 不得为负: {budget_chars}"
            raise ValueError(msg)
        if message is not None and not message:
            msg = "对话流消息不得为空（fail-closed）"
            raise ValueError(msg)
        excluded_codes = tuple(  # A 线 wire=编号串：排除集按注册表解析为同命名空间
            resolve_event_type(t).code_str for t in AUDIT_EVENT_TYPES
        )
        candidates = self._query.events_excluding_types(excluded_codes)
        message_line: str | None = None
        used = 0
        if message is not None:
            message_line = f"[user] {message}"
            used = self._estimator.estimate_chars(message_line)
            if used > budget_chars:
                msg = (
                    f"消息行估算 {used} 超预算 {budget_chars}"
                    "（对话流一等入口不截断，fail-closed）"
                )
                raise ValueError(msg)
        picked: list[Event] = []
        texts: list[str] = []
        for event in reversed(candidates):  # 尾优先：最新事件先入选
            text = render_event(event)
            cost = self._estimator.estimate_chars(text)
            if used + cost > budget_chars:
                break  # 塞满即停（skip-and-stop 不回头）
            picked.append(event)
            texts.append(text)
            used += cost
        picked.reverse()  # 恢复全序（旧→新）
        texts.reverse()
        refs: list[ContentRef] = []
        for text in texts:
            ref = self._content.put(text.encode("utf-8"), "text")
            refs.append(ref)
        if message_line is not None:
            message_ref = self._ews.persist_content(
                message_line.encode("utf-8"), "text", session
            )
            refs.append(message_ref)  # 视图尾=最新位（对话流到达语义）
        vo, input_hash = self._view_builder.build_and_persist(
            refs=refs,
            tools_hash=DEFAULT_TOOLS_HASH,
            model_params={},
            prompt_hash=DEFAULT_PROMPT_HASH,
            assemble_policy_version=ASSEMBLE_POLICY_VERSION,
            session=session,
        )
        draft = EventDraft(
            event_type="0002",
            writer_id=session.writer_id,
            uuid_v7=str(uuid_utils.uuid7()),
            intent="assemble-context",
            payload={
                "input_hash": input_hash,
                "selected_count": len(refs),
                "budget_chars": budget_chars,
                "estimated_chars": used,
                "assemble_policy_version": ASSEMBLE_POLICY_VERSION,
            },
        )
        self._ews.append_event_checked(draft, session)  # P1：决策先于模型调用落盘
        return AssembleResult(
            view=vo,
            input_hash=input_hash,
            selected_uuids=tuple(event.uuid_v7 for event in picked),
            estimated_chars=used,
        )
