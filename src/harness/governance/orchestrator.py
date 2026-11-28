"""GovOrchestrator：治理编排代落管线（L4，二次 §5.3 触发表）。

- 职责：治理六词（3007-3012）+3013 审批拒绝的**编排代落**——被治理者写不进
  （评审 §2.1/§7：权限变更轨迹不进被治理者分片），经审计出口落 `_audit`
  （W3 路由 3004-3013 臂，A7）；每笔代落前 **D8 重放校验**（注入 callable，
  脏流即抛，fail-closed 不代落）；
- 触发表（二次 §5.3）：
  3007/3008 ← 3003 批准引用（批准有效 ∧ 目标当前态可变）；
  3009 ← 2004 阻断证实/拒绝熔断（置空快照生成·保留 r,m）+ 调度挂起；
  3010 ← 用户批准（只认用户侧·3009 快照存在）+ 调度恢复（排队 4018 进装配）；
  3011 ← 中介发起+批准（scope 路径合法，payload 记发起+批准链）；
  3012 ← 委派终态自动/批次扫描兜底（终态证据经投影确认）；
  3013 ← 用户否决（目标 3002 处于 pending——组合 ReplayApprovalStore）；
- 批次扫描（兜底）：对"挂生效态∧发起者已死"只发信号不落账；到期 3011 → 代落 3012；
- 处置链：注记→警告→熔断→关联冻结（2008/2004 触发 3009 由调用方衔接）。

前置校验的注入点：approve_lookup（批准引用→存在性）/role_state（目标当前态）/
scope_validator（3011 路径合法）——阶段 0 最小形态，投影接入后换真实现。
"""

from __future__ import annotations

from collections.abc import Callable

from harness.governance.approval_store import ApprovalState, ReplayApprovalStore
from harness.session import SessionContext
from harness.versioning.event_write_service import EventWriteService

C_PROMOTE = "3007"
C_DEMOTE = "3008"
C_FREEZE = "3009"
C_UNFREEZE = "3010"
C_GRANT = "3011"
C_REVOKE = "3012"
C_APPROVAL_DENIED = "3013"


class GovOrchestrator:
    """治理编排（L4 组件；被治理者写不进=结构性隔离的代落唯一入口）。"""

    def __init__(
        self,
        ews: EventWriteService,
        session: SessionContext,
        *,
        replay_check: Callable[[], None],
        now_ms: Callable[[], int],
        approvals: ReplayApprovalStore | None = None,
        role_state: Callable[[str], str] | None = None,
        scope_validator: Callable[[list[str]], None] | None = None,
        on_freeze: Callable[[str], None] | None = None,
        on_unfreeze: Callable[[str], None] | None = None,
    ) -> None:
        """replay_check=D8（脏流即抛，fail-closed）；now_ms=TTL 读时求值时钟源（与落账
        时钟同源注入）；approvals=B3 视图（3013 pending 校验）；
        role_state=目标当前态读数（3007/3008 可变性校验）；scope_validator=3011 路径合法性；
        on_freeze/on_unfreeze=调度挂起/恢复回调（3010 只认用户侧由 payload 决策源承载）。"""
        self._ews = ews
        self._session = session
        self._replay_check = replay_check
        self._now_ms = now_ms
        self._approvals = approvals
        self._role_state = role_state
        self._scope_validator = scope_validator
        self._on_freeze = on_freeze
        self._on_unfreeze = on_unfreeze

    # --- 代落核心 ---

    def _emit(self, word: str, payload: dict) -> str:
        """D8 前置 → 审计出口代落（W3 路由 3004-3013 → _audit）。返回事件 uuid。"""
        self._replay_check()
        receipt = self._ews.append_event_audit(word, payload, self._session)
        return receipt.affected_event_ids[0]

    # --- 晋升/降职（3007/3008）---

    def promote(self, target_writer: str, approval_ref: str) -> str:
        """3007 晋升：追加 delegate/view 段 + git 段 Gw→G(batch)。"""
        return self._role_change(C_PROMOTE, target_writer, approval_ref)

    def demote(self, target_writer: str, approval_ref: str) -> str:
        """3008 降职：删除对应段（逆操作；冻结后降格备注关联冻结）。"""
        return self._role_change(C_DEMOTE, target_writer, approval_ref)

    def _role_change(self, word: str, target_writer: str, approval_ref: str) -> str:
        if not approval_ref:
            msg = f"{word} 必带批准引用（触发表：3003 批准）"
            raise ValueError(msg)
        if self._role_state is not None:
            state = self._role_state(target_writer)
            if state not in ("normal", "intermediary", "frozen"):
                msg = f"目标 {target_writer!r} 当前态 {state!r} 不可变（前置校验）"
                raise ValueError(msg)
        return self._emit(word, {"target": target_writer, "approval_ref": approval_ref})

    # --- 冻结/解冻（3009/3010）---

    def freeze(self, target_writer: str, snapshot: dict, *, reason: str) -> str:
        """3009 冻结：动作字母按保留集(r,m)置空（快照入 payload）+ 调度挂起。"""
        if not snapshot:
            msg = "3009 置空快照不得为空（解冻回填依据）"
            raise ValueError(msg)
        uuid = self._emit(
            C_FREEZE,
            {"target": target_writer, "snapshot": snapshot, "reason": reason},
        )
        if self._on_freeze is not None:
            self._on_freeze(target_writer)  # 调度挂起（伴随会话挂起）
        return uuid

    def unfreeze(self, target_writer: str, snapshot: dict, *, user_approval_ref: str) -> str:
        """3010 解冻：按 3009 快照回填——**只认用户侧批准**（payload 决策源=human）。"""
        if not snapshot:
            msg = "3010 须按 3009 快照回填（快照存在为前置）"
            raise ValueError(msg)
        if not user_approval_ref:
            msg = "3010 解冻只认用户侧批准引用（触发表硬规则）"
            raise ValueError(msg)
        uuid = self._emit(
            C_UNFREEZE,
            {
                "target": target_writer,
                "snapshot": snapshot,
                "approval_ref": user_approval_ref,
                "decision_source": "human",
            },
        )
        if self._on_unfreeze is not None:
            self._on_unfreeze(target_writer)  # 调度恢复（排队 4018 进装配）
        return uuid

    # --- 授予/收回（3011/3012）---

    def grant(self, target_writer: str, scope: list[str], approval_ref: str) -> str:
        """3011 授予：子 file:/tools: 路径集合扩（生效期=委派终态）。"""
        if not scope:
            msg = "3011 scope 路径集合不得为空"
            raise ValueError(msg)
        if self._scope_validator is not None:
            self._scope_validator(scope)  # 路径合法性（非法即抛）
        return self._emit(
            C_GRANT,
            {"target": target_writer, "scope": scope, "approval_ref": approval_ref,
             "initiator": self._session.writer_id},
        )

    def revoke(self, target_writer: str, terminal_evidence: dict) -> str:
        """3012 收回：终态证据（4011/4014/4015/2007）经投影确认后代落。"""
        if not terminal_evidence:
            msg = "3012 终态证据不得为空（投影确认前置）"
            raise ValueError(msg)
        return self._emit(C_REVOKE, {"target": target_writer, "evidence": terminal_evidence})

    # --- 审批拒绝（3013，组合 B3 视图）---

    def deny_approval(self, required_id: str) -> str:
        """3013 审批拒绝：目标 3002 处于 pending（B3 视图读时求值）。"""
        if self._approvals is None:
            msg = "3013 需要 ReplayApprovalStore（pending 校验）"
            raise ValueError(msg)
        state = self._approvals.status_of(required_id, now_ms=self._now_ms())
        if state != ApprovalState.REQUIRED:
            msg = f"目标 3002 {required_id!r} 非 pending（当前 {getattr(state, 'value', state)!r}）"
            raise ValueError(msg)
        return self._emit(
            C_APPROVAL_DENIED,
            {"approval_required_uuid": required_id, "decision_source": "human"},
        )

    # --- 循环观测与处置链衔接（C3：边16/17，组合 B2 LoopDetector）---

    def record_loop(
        self,
        target_writer: str,
        signature: str,
        count: int,
        *,
        fuse_threshold: int = 3,
        fuse_snapshot: dict | None = None,
    ) -> str:
        """边16/17：2008 循环观测代落（编排●）——注记级；count 达熔断阈值
        → 关联 3009 冻结（处置链注记→警告→熔断→关联冻结；fuse_snapshot=
        置空快照，达阈值未提供即抛——fail-closed）。"""
        if count >= fuse_threshold and not fuse_snapshot:
            msg = "2008 达熔断阈值须提供置空快照（关联 3009 冻结）——前置校验不落账"
            raise ValueError(msg)  # fail-closed：观测与冻结同原子，半截状态不存在
        uuid = self._emit(
            "2008",
            {"target": target_writer, "signature": signature, "count": count},
        )
        if count >= fuse_threshold:
            self.freeze(
                target_writer, fuse_snapshot,
                reason=f"2008 循环签名 {signature[:12]}… 达熔断阈值 {count}",
            )
        return uuid

    # --- 批次扫描兜底（§5.3）---

    def batch_sweep(self, expired_grants: list[tuple[str, dict]]) -> list[str]:
        """批次边界兜底：到期 3011 → 代落 3012（防授予泄漏存活）。
        "挂生效态∧发起者已死"的委派只发信号不落账——调用方处理信号。"""
        return [self.revoke(target, evidence) for target, evidence in expired_grants]
