"""DelegateRuntime：委派生命周期状态机（L5，二次 §6.2 十九边转移表=实现契约）。

- 事件源状态：每委派的状态由事件流重建（重放全序过滤 payload.delegation_id），
  零内存态零后台——重启后 state_of 恢复（G6 委派链重放依据）；
- delegation_id=4010 事件 uuid_v7；后续事件 payload["delegation_id"] 回指
  （wire 约定，偏移台账随记）；
- 落账人纪律：每边落账人随边（转移表括注）——中介边（4010/4013/4014/4016/
  4017/4006）由 delegator 会话调用，worker 边（4015/4012/4021/4011）由 worker
  会话调用；错位即 ValueError（结构性，不靠自觉）；
- 守卫：open=任务书已入对象库（注入 checker）；accept=worker 活跃（注入
  predicate）；pause=批准字段（4016 需批准引用）；
- 完成边（汇报→完成）=合并+批次提交（4006）触发，落账中介；3012 权限收回=
  编排代落（GovOrchestrator.revoke，B4）——不在本组件。

十九边映射（编号=二次 §6.2 行号）：1 open / 2 accept(+4012) / 3 reject /
4 amend-after-reject（改稿重发=新 4010，re-open）/ 5 pause / 6 resume /
7 amend（生效自循环）/ 9 await_input / 10 amend-answer（等待输入→生效）/
11 retract-from-awaiting / 12 retract / 13 report / 14 complete(4006) /
15 emit_orphan(2007) / 18 re-open-from-orphan / 19 confirm-discard(4014)；
8 介入（4018）与 16/17（2008 自循环/熔断分支）归 C2/C3 补齐。
"""

from __future__ import annotations

from enum import StrEnum

import uuid_utils

from harness.protocol.event import EventDraft
from harness.session import SessionContext
from harness.versioning.event_write_service import EventWriteService


class DelegationState(StrEnum):
    """委派状态（二次 §6.2：起草/拒绝/生效/暂停/等待输入/汇报/完成/撤回/孤儿）。"""

    DRAFT = "draft"  # 起草（待接受）
    REJECTED = "rejected"  # 拒绝
    ACTIVE = "active"  # 生效
    PAUSED = "paused"  # 暂停
    AWAITING_INPUT = "awaiting_input"  # 等待输入
    REPORTED = "reported"  # 汇报
    COMPLETED = "completed"  # 完成
    RETRACTED = "retracted"  # 撤回
    ORPHAN = "orphan"  # 孤儿


C_HANDOFF = "4010"
C_ACCEPT = "4015"
C_CONTEXT = "4012"
C_AMEND = "4013"
C_RETRACT = "4014"
C_PAUSE = "4016"
C_RESUME = "4017"
C_AWAIT_INPUT = "4021"
C_REPORT = "4011"
C_BATCH_CLOSED = "4006"
C_ORPHAN = "2007"

#: 落账人纪律：边→期望落账角色（delegator=中介侧/worker=被委派侧/orchestrator）
_MEDIATOR_WORDS = {C_HANDOFF, C_AMEND, C_RETRACT, C_PAUSE, C_RESUME, C_BATCH_CLOSED, C_ORPHAN}
_WORKER_WORDS = {C_ACCEPT, C_CONTEXT, C_AWAIT_INPUT, C_REPORT}


class DelegateRuntime:
    """委派生命周期（L5 组件；构造注入 EWS/查询/守卫谓词）。"""

    def __init__(
        self,
        ews: EventWriteService,
        query,
        *,
        taskbook_exists,
        worker_alive,
        delegator_check,
    ) -> None:
        """taskbook_exists(ref)->bool：open 守卫（任务书已入对象库）；
        worker_alive(writer)->bool：accept 守卫（worker 活跃）；
        delegator_check(writer)->bool：4010 发起权守卫——delegate 段唯一中介
        （评审 §2），阶段 0 注入谓词挂位，域表接入后由 PEP 承接。"""
        self._ews = ews
        self._query = query
        self._taskbook_exists = taskbook_exists
        self._worker_alive = worker_alive
        self._delegator_check = delegator_check

    # --- 状态重建（事件源） ---

    def state_of(self, delegation_id: str) -> DelegationState | None:
        """重放重建当前态；未知委派 → None。"""
        state: DelegationState | None = None
        for ev in self._query.ordered_events():
            payload = ev.payload or {}
            is_origin = ev.event_type == C_HANDOFF and ev.uuid_v7 == delegation_id
            is_linked = payload.get("delegation_id") == delegation_id
            if not (is_origin or is_linked):
                continue
            t = ev.event_type
            if t == C_HANDOFF:
                state = (DelegationState.ACTIVE if state == DelegationState.ORPHAN
                         else DelegationState.DRAFT)  # 边1/边18（重委派）
            elif t == C_ACCEPT:
                decision = payload.get("decision", "accept")
                if state == DelegationState.DRAFT:
                    state = (DelegationState.REJECTED if decision == "reject"
                             else DelegationState.ACTIVE)
            elif t == C_PAUSE and state == DelegationState.ACTIVE:
                state = DelegationState.PAUSED
            elif t == C_RESUME and state == DelegationState.PAUSED:
                state = DelegationState.ACTIVE
            elif t == C_AWAIT_INPUT and state == DelegationState.ACTIVE:
                state = DelegationState.AWAITING_INPUT
            elif t == C_AMEND and state in (DelegationState.ACTIVE,
                                            DelegationState.AWAITING_INPUT):
                state = DelegationState.ACTIVE  # 边7/边10（修订=自循环；作答=回生效）
            elif t == C_RETRACT and state in (DelegationState.ACTIVE,
                                              DelegationState.AWAITING_INPUT,
                                              DelegationState.ORPHAN):
                state = DelegationState.RETRACTED  # 边11/12/19
            elif t == C_REPORT and state == DelegationState.ACTIVE:
                state = DelegationState.REPORTED  # 边13（终态一次）
            elif t == C_ORPHAN and state == DelegationState.ACTIVE:
                state = DelegationState.ORPHAN  # 边15
            elif t == C_BATCH_CLOSED and state == DelegationState.REPORTED:
                state = DelegationState.COMPLETED  # 边14
        return state

    # --- 内部 ---

    def _delegator(self, delegation_id: str) -> str:
        """4010 的落账人（=delegator，后续中介边的落账人纪律锚点）。"""
        for ev in self._query.ordered_events():
            if ev.event_type == C_HANDOFF and ev.uuid_v7 == delegation_id:
                return ev.writer_id
        msg = f"未知委派 {delegation_id!r}"
        raise ValueError(msg)

    def line_of(self, delegation_id: str) -> str:
        """委派线别（delegate|investigate）——4010 payload 读数。"""
        for ev in self._query.ordered_events():
            if ev.event_type == C_HANDOFF and ev.uuid_v7 == delegation_id:
                return str((ev.payload or {}).get("line") or "delegate")
        msg = f"未知委派 {delegation_id!r}"
        raise ValueError(msg)

    def _guard_mutable_line(self, delegation_id: str, word: str) -> None:
        """调查线纯只读：无修订/撤回/请求输入通道（缺证走 0003 结论+2001）。"""
        if self.line_of(delegation_id) == "investigate":
            msg = f"调查线无 {word} 通道（纯只读；缺证走 0003 结论+2001 未证实）"
            raise ValueError(msg)

    def _worker(self, delegation_id: str) -> str:
        """4010 payload 记 worker writer（worker 边落账人锚点）。"""
        for ev in self._query.ordered_events():
            if ev.event_type == C_HANDOFF and ev.uuid_v7 == delegation_id:
                return str((ev.payload or {}).get("worker") or "")
        msg = f"未知委派 {delegation_id!r}"
        raise ValueError(msg)

    def _emit(self, word: str, session: SessionContext, delegation_id: str,
              extra: dict | None = None, gen: dict | None = None) -> str:
        """落账人纪律 + 词位发射（payload 统一携 delegation_id 回指）。

        gen=生成型词的四元 hash 字段（4011 汇报为生成型——input_hash/model/
        prompt_version/output_hash 必有，评审 4011 行）。"""
        if word in _MEDIATOR_WORDS and session.writer_id != self._delegator(delegation_id):
            msg = f"边 {word} 落账人=delegator，实际 {session.writer_id!r}（落账人纪律）"
            raise ValueError(msg)
        if word in _WORKER_WORDS and session.writer_id != self._worker(delegation_id):
            msg = f"边 {word} 落账人=worker，实际 {session.writer_id!r}（落账人纪律）"
            raise ValueError(msg)
        payload = {"delegation_id": delegation_id}
        if extra:
            payload.update(extra)
        fields = dict(
            event_type=word,
            writer_id=session.writer_id,
            uuid_v7=str(uuid_utils.uuid7()),
            intent=f"{word} {delegation_id}",
            payload=payload,
        )
        if gen:
            fields.update(gen)
        draft = EventDraft(**fields)
        receipt = self._ews.append_event_checked(draft, session)
        return receipt.affected_event_ids[0]

    def _require_state(self, delegation_id: str, allowed: set[DelegationState],
                       word: str) -> DelegationState:
        state = self.state_of(delegation_id)
        if state not in allowed:
            msg = f"边 {word} 不允许自 {getattr(state, 'value', None)!r}（转移表 §6.2）"
            raise ValueError(msg)
        return state

    # --- 中介边 ---

    def open(self, taskbook_ref: str, worker: str, call_id: str,
             session: SessionContext, *, line: str = "delegate") -> str:
        """边1：4010 发出（守卫=任务书已入对象库；call_id=配对触发 4008——
        二次 §1.1 CALL_ID_REQUIRED）→ 起草。返回 delegation_id=4010 uuid。

        line="delegate"（委派线，默认）|"investigate"（调查线——纯只读：
        无修订/撤回/请求输入通道，缺证走 0003 结论+2001 未证实，评审 4021 行）。"""
        if not self._taskbook_exists(taskbook_ref):
            msg = f"任务书未入对象库：{taskbook_ref!r}（边1 守卫）"
            raise ValueError(msg)
        if not self._delegator_check(session.writer_id):
            msg = f"{session.writer_id!r} 无 delegate 段（4010 发起权=中介唯一，评审 §2）"
            raise ValueError(msg)
        if not call_id:
            msg = "4010 必有非空 call_id（配对触发 tool_call）"
            raise ValueError(msg)
        if line not in ("delegate", "investigate"):
            msg = f"line 须为 delegate|investigate，得到 {line!r}"
            raise ValueError(msg)
        draft = EventDraft(
            event_type=C_HANDOFF,
            writer_id=session.writer_id,
            uuid_v7=str(uuid_utils.uuid7()),
            intent=f"handoff -> {worker}",
            call_id=call_id,
            payload={"worker": worker, "taskbook_ref": taskbook_ref,
                     "trigger_call_id": call_id, "line": line},
        )
        receipt = self._ews.append_event_checked(draft, session)
        return receipt.affected_event_ids[0]

    def re_open(self, delegation_id: str, taskbook_ref: str, call_id: str,
                session: SessionContext) -> str:
        """边18（孤儿重委派）：人工裁决（用户指令）→ 新 4010 → 生效。
        边4（拒绝后改稿重发）同构：新任务书+新 4010 → 起草（新 delegation_id）。
        call_id=新触发 tool_call 配对键。"""
        if not self._taskbook_exists(taskbook_ref):
            msg = f"任务书未入对象库：{taskbook_ref!r}（改稿/重委派守卫）"
            raise ValueError(msg)
        if not call_id:
            msg = "4010 必有非空 call_id（配对触发 tool_call）"
            raise ValueError(msg)
        state = self.state_of(delegation_id)
        if state not in (DelegationState.ORPHAN, DelegationState.REJECTED):
            msg = f"重委派/改稿仅自 orphan/rejected（当前 {getattr(state, 'value', None)!r}）"
            raise ValueError(msg)
        worker = self._worker(delegation_id)
        draft = EventDraft(
            event_type=C_HANDOFF,
            writer_id=session.writer_id,
            uuid_v7=str(uuid_utils.uuid7()),
            intent=f"re-handoff -> {worker}",
            call_id=call_id,
            payload={"worker": worker, "taskbook_ref": taskbook_ref,
                     "trigger_call_id": call_id},
        )
        receipt = self._ews.append_event_checked(draft, session)
        return receipt.affected_event_ids[0]

    def pause(self, delegation_id: str, approval_ref: str, session: SessionContext) -> str:
        """边5：4016 暂停（守卫=批准字段）生效→暂停。"""
        self._require_state(delegation_id, {DelegationState.ACTIVE}, C_PAUSE)
        if not approval_ref:
            msg = "4016 暂停需批准字段（边5 守卫）"
            raise ValueError(msg)
        return self._emit(C_PAUSE, session, delegation_id,
                          {"approval_ref": approval_ref})

    def resume(self, delegation_id: str, session: SessionContext) -> str:
        """边6：4017 恢复 暂停→生效。"""
        self._require_state(delegation_id, {DelegationState.PAUSED}, C_RESUME)
        return self._emit(C_RESUME, session, delegation_id)

    def retract(self, delegation_id: str, session: SessionContext) -> str:
        """边11/12/19：4014 优雅收尾（生效/等待输入→撤回；孤儿确认废弃→终态）。"""
        self._guard_mutable_line(delegation_id, "4014")
        self._require_state(
            delegation_id,
            {DelegationState.ACTIVE, DelegationState.AWAITING_INPUT,
             DelegationState.ORPHAN},
            C_RETRACT,
        )
        return self._emit(C_RETRACT, session, delegation_id)

    def complete(self, delegation_id: str, session: SessionContext) -> str:
        """边14：合并+批次提交（4006，守卫=批次边界校验过由调用方保证）→ 完成。
        3012 权限收回=编排代落（GovOrchestrator.revoke，B4），不在本组件。"""
        self._require_state(delegation_id, {DelegationState.REPORTED}, C_BATCH_CLOSED)
        return self._emit(C_BATCH_CLOSED, session, delegation_id)

    # --- 请求输入应答环与修订/介入（C2：边7/8/9/10）---

    def await_input(self, delegation_id: str, missing: str, why: str,
                    session: SessionContext) -> str:
        """边9：4021 请求输入（worker 缺输入自落；不暂停监管不延期超时）→ 等待输入。"""
        self._require_state(delegation_id, {DelegationState.ACTIVE}, C_AWAIT_INPUT)
        self._guard_mutable_line(delegation_id, "4021")
        return self._emit(C_AWAIT_INPUT, session, delegation_id,
                          {"missing": missing, "why": why})

    def amend(self, delegation_id: str, taskbook_ref: str,
              session: SessionContext) -> str:
        """边7/边10：4013 修订（生效自循环）或作答（等待输入→生效）——
        输入随新任务书（修订内容经引用到达）。"""
        self._guard_mutable_line(delegation_id, "4013")
        self._require_state(
            delegation_id,
            {DelegationState.ACTIVE, DelegationState.AWAITING_INPUT},
            C_AMEND,
        )
        if not self._taskbook_exists(taskbook_ref):
            msg = f"任务书未入对象库：{taskbook_ref!r}（修订/作答内容经引用到达）"
            raise ValueError(msg)
        return self._emit(C_AMEND, session, delegation_id,
                          {"taskbook_ref": taskbook_ref})

    def inject(self, delegation_id: str, instruction: str,
               session: SessionContext) -> str:
        """边8：4018 介入（落账=目标角色；对任何角色可用）→ 生效自循环。"""
        self._require_state(delegation_id, {DelegationState.ACTIVE}, "4018")
        if session.writer_id != self._worker(delegation_id):
            msg = f"边 4018 落账人=目标角色，实际 {session.writer_id!r}（落账人纪律）"
            raise ValueError(msg)
        return self._emit("4018", session, delegation_id,
                          {"instruction": instruction})

    # --- 孤儿发射（C3：边15，衔接 B2 OrphanDetector findings）---

    def emit_orphan(self, delegation_id: str, session: SessionContext) -> str:
        """边15：2007 孤儿（中介落账；守卫=生效 ∧ worker 死/挂起 ∧ 无 4011——
        active 即无 4011[已汇报则态变 reported]）。挂起态孤儿经 resume 后死同判。"""
        self._require_state(delegation_id, {DelegationState.ACTIVE}, C_ORPHAN)
        worker = self._worker(delegation_id)
        if self._worker_alive(worker):
            msg = f"worker {worker!r} 活跃——非孤儿（B2 OrphanDetector findings 为准）"
            raise ValueError(msg)
        return self._emit(C_ORPHAN, session, delegation_id,
                          {"worker": worker, "dead": True})

    # --- worker 边（C2 请求输入环详述）---

    def accept(self, delegation_id: str, session: SessionContext) -> tuple[str, str]:
        """边2：4015=接受+4012 首视图固化（守卫=worker 活跃）→ 生效。"""
        self._require_state(delegation_id, {DelegationState.DRAFT}, C_ACCEPT)
        worker = self._worker(delegation_id)
        if not self._worker_alive(worker):
            msg = f"worker {worker!r} 不活跃（边2 守卫）"
            raise ValueError(msg)
        accepted = self._emit(C_ACCEPT, session, delegation_id, {"decision": "accept"})
        context = self._emit(C_CONTEXT, session, delegation_id)
        return accepted, context

    def reject(self, delegation_id: str, reason: str, session: SessionContext) -> str:
        """边3：4015=拒绝附理由 → 拒绝。"""
        self._require_state(delegation_id, {DelegationState.DRAFT}, C_ACCEPT)
        return self._emit(C_ACCEPT, session, delegation_id,
                          {"decision": "reject", "reason": reason})

    def report(self, delegation_id: str, claims: dict, *, input_hash: str,
               model: str, prompt_version: str, output_hash: str,
               session: SessionContext) -> str:
        """边13：4011 终态汇报（生成型：四元 hash 必有；因果回指 4010）→ 汇报
        （终态一次：重复 report 被转移表拒）。"""
        self._require_state(delegation_id, {DelegationState.ACTIVE}, C_REPORT)
        return self._emit(
            C_REPORT, session, delegation_id,
            {"claims": claims},
            gen={"input_hash": input_hash, "model": model,
                 "prompt_version": prompt_version, "output_hash": output_hash,
                 "output_kind": "text"},  # 生成型禁 record（LF-03 枚举语义）
        )
