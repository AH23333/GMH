"""EventWriteService：唯一事件入口（L2，蓝图 §1"唯一不可绕过函数"的实例级表述）。

- append 按事件类型路由（架构 7.2 双入口）：
  审计类型（AUDIT_EVENT_TYPES）→ append_event_audit（白名单硬校验，跳过 PEP，
  不递归检查）；其余 → append_event_checked（先过 PEP；审计类型混入即抛，
  架构 7.2 WL）。除本服务外任何模块不得 import EventStore 写方法——
  不可绕过的不是函数名，而是注入路径（bootstrap 只把带写权的本服务交给上层）；
- 拒绝语义：deny / approval_required → PolicyRejected（携带 Decision，审计
  事件已由 PEP 经 audit 路径落盘，架构 v5.2 H3 零审计漏洞）；
  approval_required 的批准→原操作流（approval_ref 回填，架构 7.2 崩溃中间态）
  属后续审批切片，本切片只保证"判出待批当刻已留痕"；
- 填充（EventDraft 未落盘形态补齐，蓝图 §9）：hlc（有 causal_parent_hlc 走
  Clock.observe，否则 advance）/ seq（EventStore.next_seq，P6：截断后最后
  完整行 +1）/ prev_hash（本分片链：末事件 JCS hash；空分片 GENESIS_PREV_HASH，
  P4；O(n) 读正确性优先，规模触发 SQLite 物化后走水位缓存）；
- 脱敏（架构 7.1 W→W）：intent / decision / payload 递归文本字段写前过
  Redactor（结构保持替换）；白名单按来源路径评估（P11）——source_path =
  写入分片路径；audit 载荷同过脱敏（审计文本同样不得带密钥落盘）；
- 行序列化：json.dumps(to_json_dict(), ensure_ascii=False)（蓝图 §5 行格式
  钉死：存原文，JCS 只做哈希输入）；
- persist_view（A3 不变量：对象先于视图）：逐 ref 在 ContentStore 校验存在
  与 hash，再落 ViewObject，返回 input_hash；装配输出（ViewBuilder）在调
  模型前必须先落盘（架构 7.1）；
- L2 不 import L4（蓝图 §2 图）：PEP 以注入协议 PolicyEnforcement 表达
  （与 L4→L3 降级"逻辑引用，非 import"同模式），真实 PEP 由 bootstrap 装配；
- Receipt（P12）：unit_open / cumulative_counts / next_commit_hint 阶段 0
  填确定性占位（unit 生命周期与 commit 提示在对应切片接线后取真值）。
"""

import json
from typing import ClassVar, Protocol

import uuid_utils

from harness.protocol.canonical import (
    GENESIS_PREV_HASH,
    JSONValue,
    jcs_sha256_hex,
    loads_strict,
)
from harness.protocol.decision import (
    AUDIT_EVENT_TYPES,
    AUDIT_WRITER_ID,
    SYSTEM_WRITER_ID,
    Decision,
)
from harness.protocol.event import Event, EventDraft, GeneratedEvent
from harness.protocol.hlc import HLC
from harness.protocol.receipt import Receipt
from harness.protocol.refs import ContentRef
from harness.protocol.registry import EventTypeSpec, resolve_event_type
from harness.protocol.view import ViewObject
from harness.session import SessionContext
from harness.substrate.clock import Clock
from harness.substrate.content_store import ContentStore
from harness.substrate.event_store import EventStore
from harness.substrate.redactor import Redactor
from harness.substrate.view_store import ViewStore
from harness.substrate.writer_registry import shard_relpath
from harness.versioning.query_service import QueryService
from harness.versioning.replay_service import ReplayService


class PolicyRejected(Exception):
    """PEP 拒绝 / 待批（原事件未落盘，蓝图 §9 append 契约的拒绝臂）。

    decision.result == "deny"：策略拒绝；"3002"：待批挂起
    （approval_required 审计事件已落盘，架构 7.2）；两种情况审计痕迹均已
    由 PEP 留下（架构 v5.2 H3）。
    """

    def __init__(self, decision: Decision) -> None:
        super().__init__(f"{decision.result}: {decision.reason_code}")
        self.decision = decision


class PolicyEnforcement(Protocol):
    """PEP 注入协议（L2 不 import L4；结构化注入，蓝图 §2 图语义）。"""

    def check(self, event: EventDraft, session: SessionContext) -> Decision: ...


class EventWriteService:
    """唯一事件入口（主进程单例，蓝图 §4；构造注入全依赖）。"""

    def __init__(
        self,
        pep: PolicyEnforcement,
        event_store: EventStore,
        content_store: ContentStore,
        view_store: ViewStore,
        clock: Clock,
        redactor: Redactor,
        query: QueryService | None = None,
    ) -> None:
        self._pep = pep
        self._event_store = event_store
        self._content_store = content_store
        self._view_store = view_store
        self._clock = clock
        self._redactor = redactor
        # W5 触发器校验走 L2 投影面（评审 L84 两平面分立——检测/校验
        # 输入一律取自派生投影，不触分片原文）；未注入时自建同款底座
        # （QueryService→ReplayService，同层只读零事件，非第二套读路径）。
        self._query = (
            query if query is not None else QueryService(ReplayService(event_store))
        )

    # --- 蓝图 §9 唯一入口 ---

    def append(self, event: EventDraft, session: SessionContext) -> Receipt:
        """按事件类型路由（架构 7.2 + A7 四臂）：审计出口词位（24 集）走 audit
        路径并按 W3 四臂路由分片；其余走 checked（先过 PEP）。"""
        spec = resolve_event_type(event.event_type)
        if spec.en in AUDIT_EVENT_TYPES:
            routed = event.model_copy(
                update={"writer_id": self._route_writer(spec, session.writer_id)}
            )
            return self._append(routed, session, None)
        return self.append_event_checked(event, session)

    @staticmethod
    def _route_writer(spec: EventTypeSpec, session_writer: str) -> str:
        """A7 路由四臂（二次 §3.1 W3 / 四次 §3.7）：
        3001-3003 角色自落（actor 分片）；3004-3013 治理/审计词 → `_audit`
        保留分片；系统观测词（编排列 ●）→ orchestrator 分片；其余=调用方分片。"""
        if 3001 <= spec.code <= 3003:
            return session_writer
        if 3004 <= spec.code <= 3013:
            return AUDIT_WRITER_ID
        if spec.attribution.get("orchestrator") == "●":
            return SYSTEM_WRITER_ID
        return session_writer

    def persist_view(self, vo: ViewObject, session: SessionContext) -> str:
        """A3：引用对象先在 ContentStore 落盘（逐 ref 校验），再落 ViewObject。"""
        for ref in vo.refs:
            self._content_store.get(ref)  # 缺对象 / hash 不符即抛
        return self._view_store.put(vo)

    def persist_content(
        self, data: bytes, kind: str, session: SessionContext
    ) -> "ContentRef":
        """唯一内容写入口（LF-01）：写前过 Redactor，再落 ContentStore。

        - 模型输出 / 工具结果 / 工具指令等内容字节一律经此入口——调用方
          不得直连 ContentStore.put（与"唯一事件入口"同手法：不可绕过的
          是注入路径）；
        - 内容面零白名单豁免（fail-closed）：source_path=None——P11 白名单
          只作用于事件行（分片路径评估），内容对象一律脱敏；
        - 结构保持替换：只换命中片段（`REDACTED<rule_id-posN>`），JSON 结构
          不破（工具指令脱敏后仍可解析）。
        """
        text = data.decode("utf-8")
        redacted = self._redactor.redact(text, None).text
        return self._content_store.put(redacted.encode("utf-8"), kind)

    def read_content(self, ref: ContentRef) -> bytes:
        """内容读取转发（深校验 hash；供适配器渲染/解引用——读无脱敏关切）。"""
        return self._content_store.get(ref)

    # --- 双路径（架构 7.2）---

    def append_event_checked(
        self, event: EventDraft, session: SessionContext
    ) -> Receipt:
        """checked 路径：先过 PEP；审计出口词位混入即抛（架构 7.2 WL）；
        保留命名空间 writer 拒收（LF-02 结构性隔离，fail-closed 双保险）。"""
        spec = resolve_event_type(event.event_type)
        if spec.en in AUDIT_EVENT_TYPES:
            msg = f"审计事件 {event.event_type!r} 不得走 checked（架构 7.2 WL）"
            raise ValueError(msg)
        if event.writer_id.startswith("_") or event.writer_id == SYSTEM_WRITER_ID:
            msg = "保留命名空间 writer 只能经 audit 路径写入（LF-02 结构性隔离）"
            raise ValueError(msg)
        decision = self._pep.check(event, session)
        if decision.result != "allow":
            raise PolicyRejected(decision)
        self._w5_checks(event)
        return self._append(event, session, decision)

    # --- W5 触发器校验族（二次 §3.2 四校验表；输入一律取自 L2 投影面，
    #     评审 L84 两平面分立——不触分片原文）---

    #: (开启词, 关闭词, payload id 键)——唯一性/关闭校验共用形
    _W5_PAIRS: ClassVar[dict[int, tuple[str, str, str]]] = {
        4003: ("4003", "4004", "unit_id"),
        4005: ("4005", "4006", "batch_id"),
    }

    #: W5 写路径高频，链完整性由对账尺族/commit 四臂守——投影消费跳链校验
    _VERIFY = False

    def _w5_checks(self, event: EventDraft) -> None:
        """四校验总闸：配对/切点/关闭/唯一性——先于动作，失败整笔不落账。"""
        spec = resolve_event_type(event.event_type)
        self._w5_check_uniqueness(spec, event)
        self._w5_check_pairing(spec, event)
        self._w5_check_cutpoint(spec, event)
        self._w5_check_closure(spec, event)

    def _w5_check_uniqueness(
        self, spec: EventTypeSpec, event: EventDraft
    ) -> None:
        """唯一性：4003/4005 的 unit_id/batch_id 不得与**未关闭的同类**冲突
        ——拒绝开启（先于动作，整笔不落账）。

        投影折叠态（append-only 后写覆盖）；无 id 值不校验
        （schema 面职责，W5 只管同类冲突）。
        """
        pair = self._W5_PAIRS.get(spec.code)
        if pair is None:
            return
        open_word, close_word, id_key = pair
        identifier = (event.payload or {}).get(id_key)
        if not isinstance(identifier, str) or not identifier:
            return
        state = self._query.fold_pair_state(
            open_word, close_word, id_key, verify_chain=self._VERIFY
        )
        if state.get(identifier, False):
            msg = (
                f"W5 唯一性：{spec.code_str} 的 {id_key}={identifier!r} "
                f"存在未关闭的同类（二次 §3.2 唯一性校验——拒绝开启）"
            )
            raise ValueError(msg)

    def _w5_check_pairing(self, spec: EventTypeSpec, event: EventDraft) -> None:
        """配对：4009 到达须有同 call_id 的 4008（同 writer 分片内）
        ——拒绝该笔；孤儿 result 场景 2006 由检测器侧产出（四次 §6 出口）。"""
        if spec.code != 4009:
            return
        if not event.call_id:
            msg = "W5 配对：4009 缺 call_id（工具事件配对键必有）——拒绝该笔"
            raise ValueError(msg)
        for ev in self._query.events_of_type("4008", verify_chain=self._VERIFY):
            if ev.uuid_v7 == event.call_id and ev.writer_id == event.writer_id:
                return
        msg = (
            f"W5 配对：4009 的 call_id={event.call_id!r} 在同 writer 分片内"
            f"无配对 4008（二次 §3.2 配对校验——拒绝该笔）"
        )
        raise ValueError(msg)

    def _w5_check_cutpoint(self, spec: EventTypeSpec, event: EventDraft) -> None:
        """切点：1002 引用的压缩范围边界不得落在 4008/4009 对之间
        ——拒绝该笔（批次②裁定：边界=payload 的 scope_first_hlc/scope_last_hlc
        HLC 闭区间；无边界不校验——同唯一性"无 id 不校验"先例；
        悬空 call（无配对 result）不适用切点，归配对校验与恢复路径管辖）。"""
        if spec.code != 1002:
            return
        payload = event.payload or {}
        first = payload.get("scope_first_hlc")
        last = payload.get("scope_last_hlc")
        if first is None and last is None:
            return
        lo = self._parse_scope_hlc(first, "scope_first_hlc")
        hi = self._parse_scope_hlc(last, "scope_last_hlc")
        if lo > hi:
            msg = "W5 切点：压缩范围边界倒置（scope_first_hlc > scope_last_hlc）"
            raise ValueError(msg)
        calls = {
            ev.uuid_v7: ev
            for ev in self._query.events_of_type("4008", verify_chain=self._VERIFY)
            if ev.writer_id == event.writer_id
        }
        for ev in self._query.events_of_type("4009", verify_chain=self._VERIFY):
            if ev.writer_id != event.writer_id:
                continue
            call = calls.get(ev.call_id or "")
            if call is None:
                continue
            call_inside = lo <= call.hlc <= hi
            result_inside = lo <= ev.hlc <= hi
            if call_inside != result_inside:
                msg = (
                    f"W5 切点：压缩范围边界落在 4008/4009 对之间"
                    f"（call={ev.call_id!r} 与 result={ev.uuid_v7!r} 跨界）"
                    f"——拒绝该笔（二次 §3.2 切点校验）"
                )
                raise ValueError(msg)

    @staticmethod
    def _parse_scope_hlc(raw: JSONValue, field: str) -> HLC:
        """切点边界解析（fail-closed）：给了边界即须形对——
        {"wall_ms": int, "logical": int}（P2 对象形），形坏拒绝（防逃校验）。"""
        if not isinstance(raw, dict):
            msg = f"W5 切点：{field} 形坏（须 P2 对象形 {{wall_ms, logical}}）"
            raise ValueError(msg)
        wall_ms = raw.get("wall_ms")
        logical = raw.get("logical")
        if not isinstance(wall_ms, int) or not isinstance(logical, int):
            msg = f"W5 切点：{field} 形坏（wall_ms/logical 须 int）"
            raise ValueError(msg)
        return HLC(wall_ms=wall_ms, logical=logical)

    def _w5_check_closure(self, spec: EventTypeSpec, event: EventDraft) -> None:
        """关闭：4004/4006 三查——前序开启存在 ∧ 无未关闭警告态 ∧ 无积压审批
        ——拒绝关闭（可修复重试）。

        警告态判定=阻断冻结代理（批次②裁定，评审 §3.1 2004 行
        "阻断触发伴随冻结 3009"）：冻结在案未解除（3009 无 3010）即
        未关闭警告态；2001/2002 过程态快照不挡关闭（后续评估自然刷新）。
        """
        if spec.code == 4004:
            pair = self._W5_PAIRS[4003]
        elif spec.code == 4006:
            pair = self._W5_PAIRS[4005]
        else:
            return
        open_word, close_word, id_key = pair
        identifier = (event.payload or {}).get(id_key)
        if not isinstance(identifier, str) or not identifier:
            return
        state = self._query.fold_pair_state(
            open_word, close_word, id_key, verify_chain=self._VERIFY
        )
        if not state.get(identifier, False):
            msg = (
                f"W5 关闭：{spec.code_str} 的 {id_key}={identifier!r} 无前序"
                f"开启（{open_word} 不在案或已关闭）——拒绝关闭（可修复重试）"
            )
            raise ValueError(msg)
        if event.writer_id in self._query.frozen_writers(verify_chain=self._VERIFY):
            msg = (
                f"W5 关闭：writer {event.writer_id!r} 冻结在案未解除"
                f"（3009 无 3010）——未关闭警告态（阻断冻结代理），拒绝关闭"
            )
            raise ValueError(msg)
        if self._query.pending_approvals(verify_chain=self._VERIFY):
            msg = (
                "W5 关闭：存在积压审批（3002 无对应 3003/3013）"
                "——拒绝关闭（可修复重试）"
            )
            raise ValueError(msg)

    def append_event_audit(
        self,
        event_type: str,
        payload: dict[str, JSONValue],
        session: SessionContext,
    ) -> Receipt:
        """audit 路径：白名单硬校验，跳过 PEP（架构 7.2 WL2；不递归检查）；
        writer 按 A7 四臂路由（3001-3003=actor 自落；3004-3013=_audit；
        系统观测词=orchestrator）。"""
        spec = resolve_event_type(event_type)
        if spec.en not in AUDIT_EVENT_TYPES:
            msg = f"白名单外事件 {event_type!r} 不得跳过 PEP（架构 7.2 WL2）"
            raise ValueError(msg)
        draft = EventDraft(
            event_type=spec.en,
            writer_id=self._route_writer(spec, session.writer_id),
            uuid_v7=str(uuid_utils.uuid7()),
            intent=spec.en,
            decision=None,  # audit 路径不携带 PEP 判定对象（词位本身即记录）
            payload=payload,
        )
        return self._append(draft, session, None)

    # --- 内部 ---

    def _append(
        self,
        draft: EventDraft,
        session: SessionContext,
        decision: Decision | None,
    ) -> Receipt:
        """填充 + 脱敏 + 落盘 + 回执（checked 与 audit 共用核心）。"""
        writer_id = draft.writer_id
        redacted = self._redact_draft(draft, shard_relpath(writer_id))
        parent = redacted.causal_parent_hlc
        hlc = self._clock.observe(parent) if parent is not None else self._clock.advance()
        seq = self._event_store.next_seq(writer_id)
        prev_hash = self._chain_prev_hash(writer_id)
        event = self._materialize(redacted, hlc, seq, prev_hash)
        line = json.dumps(event.to_json_dict(), ensure_ascii=False)
        uuid_v7, _seq = self._event_store.append_shard(writer_id, line)
        return Receipt(
            affected_event_ids=[uuid_v7],
            decisions=[decision] if decision is not None else [],
            unit_open=False,
            cumulative_counts={},
            next_commit_hint="",
        )

    def _redact_draft(self, draft: EventDraft, source_path: str) -> EventDraft:
        """写前脱敏（架构 7.1）：intent/decision.notes/payload 文本字段，结构保持。

        decision=A3 对象形（Decision|None）——只脱自由文本 notes；reason_code/
        decision_source 属登记词表不经脱敏。"""
        redacted_decision = draft.decision
        if redacted_decision is not None and redacted_decision.notes:
            redacted_decision = redacted_decision.model_copy(
                update={"notes": self._redact_text(redacted_decision.notes, source_path)}
            )
        update: dict[str, JSONValue] = {
            "intent": self._redact_text(draft.intent, source_path),
            "decision": redacted_decision,
            "payload": self._redact_value(draft.payload, source_path),
        }
        return draft.model_copy(update=update)

    def _redact_text(self, text: str, source_path: str) -> str:
        if not text:
            return text
        return self._redactor.redact(text, source_path).text

    def _redact_value(
        self, value: JSONValue | None, source_path: str
    ) -> JSONValue | None:
        """递归脱敏 JSON 值内的字符串（只替换命中片段，结构保持）。"""
        if value is None:
            return None
        if isinstance(value, str):
            return self._redact_text(value, source_path)
        if isinstance(value, list):
            return [self._redact_value(item, source_path) for item in value]
        if isinstance(value, dict):
            return {key: self._redact_value(item, source_path) for key, item in value.items()}
        return value

    def _materialize(
        self, draft: EventDraft, hlc: HLC, seq: int, prev_hash: str
    ) -> Event:
        """EventDraft + 填充值 → Event / GeneratedEvent（按注册表 kind 选类）。"""
        spec = resolve_event_type(draft.event_type)
        common: dict[str, object] = {
            "event_type": draft.event_type,
            "hlc": hlc,
            "seq": seq,
            "writer_id": draft.writer_id,
            "uuid_v7": draft.uuid_v7,
            "intent": draft.intent,
            "decision": draft.decision,
            "prev_hash": prev_hash,
            "causal_parent_hlc": draft.causal_parent_hlc,
            "approval_ref": draft.approval_ref,
            "output_kind": draft.output_kind or "record",
            "call_id": draft.call_id,
            "payload": draft.payload,
            "reason_code": draft.reason_code,
            "decision_source": draft.decision_source,
        }
        if spec.kind == "generated":
            return GeneratedEvent(
                **common,  # type: ignore[arg-type]
                input_hash=draft.input_hash,
                model=draft.model,
                prompt_version=draft.prompt_version,
                output_hash=draft.output_hash,
                thinking_ref=draft.thinking_ref,
            )
        return Event(**common, output_hash=draft.output_hash)  # type: ignore[arg-type]

    def _chain_prev_hash(self, writer_id: str) -> str:
        """本分片链上一 hash：末事件**原始行** JCS hash（LF-05：与重放侧
        链校验同口径——loads_strict(原文行)，非 parse→upcast→to_json_dict
        roundtrip 值；含缺省字段的历史行两口径字节漂移）；空分片 genesis（P4）。"""
        lines = list(self._event_store.iter_lines(writer_id))
        if not lines:
            return GENESIS_PREV_HASH
        return jcs_sha256_hex(loads_strict(lines[-1]))
