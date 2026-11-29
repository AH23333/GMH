"""Compactor：压缩链五步契约（L3，二次 §4.2；D-1/D-2/D-3）。

五步：申请 1001（用户主动线免）→ 批准 3002/3003/3013（B3 机制复用，批准绑定
一次执行——1002 经 checked 携 approval_ref，PEP 一次性消费强制）→ 题组 1003
（**题库先落盘**：persist_content 后事件才落，防事后编题 B8）→ 执行 1002
（摘要=新 ViewObject：persist_view 深校验不改写；守卫=题组已落盘）→ 判卷 1004
（确定性阈值比较：score ≥ 基线−10pp；不达标 → 3002 → 1005 批准后代落）。

- 生成型（1002/1003）四元 hash 必有；output_kind="text"（生成型禁 record）；
- 题库先落盘=ContentRef 作 baseline_ref（判卷 1004 payload 引用）；
- 回滚 1005=编排●（A7 audit 路径，编排会话代落）：视图退回原文引用集，
  字段关联 1002；二次压缩回滚目标=上一版视图（逐级回退链）；
- 触发线默认 ≤70% 硬上限（should_compress）；W5 切点校验（压缩范围边界不落
  4008/4009 对之间）属 EWS 触发器（§3.2），本组件职责=execute 落 1002 时
  携被压缩段 HLC 闭区间（scope_first_hlc/scope_last_hlc，批次②裁定）；
- 二次压缩：被压缩段可为先前摘要（scope_ref 指向先前 1002 视图）。
"""

from __future__ import annotations

import uuid_utils

from harness.protocol.canonical import JSONValue, jcs_bytes
from harness.protocol.event import EventDraft
from harness.protocol.hlc import HLC
from harness.protocol.refs import ApprovalRef, ContentRef
from harness.protocol.view import ViewObject
from harness.session import SessionContext
from harness.versioning.event_write_service import EventWriteService

C_REQUEST = "1001"
C_SUMMARY = "1002"
C_PROBE = "1003"
C_SCORE = "1004"
C_ROLLBACK = "1005"

TRIGGER_RATIO = 0.7
PASS_MARGIN_PP = 10.0


def should_compress(estimated_chars: int, budget_chars: int, *,
                    ratio: float = TRIGGER_RATIO) -> bool:
    """用量信号（触发联动 §4.2）：估算用量 ≥ budget×ratio（默认 0.7 硬上限）。"""
    if budget_chars <= 0:
        msg = "budget_chars 必须 >0"
        raise ValueError(msg)
    return estimated_chars >= budget_chars * ratio


def _generated_fields(model: str, prompt_version: str,
                      input_hash: str, output_hash: str) -> dict:
    return {"input_hash": input_hash, "model": model,
            "prompt_version": prompt_version, "output_hash": output_hash,
            "output_kind": "text"}


def _uuid() -> str:
    return str(uuid_utils.uuid7())


class Compactor:
    """压缩链五步协调器（L3 组件；生成内容由 ModelPort 产出、本组件落账）。"""

    def __init__(self, ews: EventWriteService, query) -> None:
        self._ews = ews
        self._query = query  # QueryService 兼容（守卫读事件流）

    # --- 步1：申请（1001）---

    def request(self, scope_ref: str, reason: str, session: SessionContext, *,
                budget_tokens: int | None = None,
                user_initiated: bool = False) -> str | None:
        """步1：1001 压缩申请（走批准链）；user_initiated=True 免此步（返回 None）。"""
        if user_initiated:
            return None
        payload: dict[str, JSONValue] = {"scope_ref": scope_ref, "reason": reason}
        if budget_tokens is not None:
            payload["budget_tokens"] = budget_tokens
        draft = EventDraft(
            event_type=C_REQUEST, writer_id=session.writer_id, uuid_v7=_uuid(),
            intent=f"compress request {scope_ref}", payload=payload,
        )
        receipt = self._ews.append_event_checked(draft, session)
        return receipt.affected_event_ids[0]

    # --- 步3：题组（1003，先落盘）---

    def probe_questions(self, scope_ref: str, items: list[dict], session: SessionContext,
                        *, input_hash: str, model: str,
                        prompt_version: str) -> tuple[str, ContentRef]:
        """步3：题组生成落账（**题库先落盘**：persist_content 后事件才落——B8
        基线出生证明，防事后编题）。返回 (1003 uuid, baseline_ref hash)。"""
        if not items:
            msg = "题组不得为空（G4 基线：5 题+答案存档）"
            raise ValueError(msg)
        content = jcs_bytes(items)
        ref = self._ews.persist_content(content, "text", session)
        draft = EventDraft(
            event_type=C_PROBE, writer_id=session.writer_id, uuid_v7=_uuid(),
            intent=f"probe questions for {scope_ref}",
            payload={"scope_ref": scope_ref, "items": items,
                     "baseline_ref": ref.hash},
            **_generated_fields(model, prompt_version, input_hash, ref.hash),
        )
        receipt = self._ews.append_event_checked(draft, session)
        return receipt.affected_event_ids[0], ref

    def _probe_landed(self, scope_ref: str) -> bool:
        """守卫：该范围已有 1003 题组落账（题库先于压缩——B8 纪律）。"""
        return any(
            ev.event_type == C_PROBE
            and (ev.payload or {}).get("scope_ref") == scope_ref
            for ev in self._query.ordered_events()
        )

    # --- 步4：执行（1002，摘要=新视图）---

    def execute(
        self,
        scope_ref: str,
        new_view: ViewObject,
        session: SessionContext,
        *,
        model: str,
        prompt_version: str,
        input_hash: str,
        output_hash: str,
        approval_ref: ApprovalRef | None = None,
        baseline_ref: ContentRef | None = None,
        scope_first_hlc: HLC,
        scope_last_hlc: HLC,
    ) -> str:
        """步4：1002 压缩执行（摘要=新 ViewObject 先落盘再落账，§4.1 纪律）。

        守卫：题组已落盘（scope 的 1003 在案）∧ baseline_ref 对象存在；
        approval_ref 携带 → checked 路径 PEP 一次性消费（批准绑定一次执行：
        重放/复用同 ref 即 deny）。失败语义：生成失败→0004/0005、批准失效
        重申（调用方处置，S7）。

        切点边界（批次②裁定）：scope_first_hlc/scope_last_hlc=被压缩段的
        HLC 闭区间（必传，P2 对象形入 payload）——EWS W5 切点校验据此判定
        压缩范围边界不落 4008/4009 对之间（二次 §3.2）；EWS 侧直落 1002
        无边界跳过（同唯一性"无 id 不校验"先例——生产链路经本组件必携）。
        """
        if not self._probe_landed(scope_ref):
            msg = f"题组未落盘（1003 缺 {scope_ref!r}）——压缩执行前置 B8"
            raise ValueError(msg)
        if baseline_ref is not None:
            self._ews.read_content(baseline_ref)  # 题库对象深校验存在
        payload: dict[str, JSONValue] = {
            "scope_ref": scope_ref,
            "baseline_ref": baseline_ref or "",
            "approval_ref": (approval_ref.granted_id if approval_ref else ""),
            "scope_first_hlc": scope_first_hlc.to_json_dict(),
            "scope_last_hlc": scope_last_hlc.to_json_dict(),
        }
        draft = EventDraft(
            event_type=C_SUMMARY, writer_id=session.writer_id, uuid_v7=_uuid(),
            intent=f"compress execute {scope_ref}",
            payload=payload,
            approval_ref=approval_ref,  # 完整对象：消费标记落真实 3002 required_id
            **_generated_fields(model, prompt_version, input_hash, output_hash),
        )
        self._ews.persist_view(new_view, session)  # 摘要=新视图先落盘（§4.1 纪律）
        receipt = self._ews.append_event_checked(draft, session)
        return receipt.affected_event_ids[0]

    # --- 步5：判卷（1004）---

    def score(self, scope_ref: str, baseline_ref: str, score: float,
              baseline_score: float, per_item: list[dict],
              session: SessionContext) -> tuple[str, bool]:
        """步5：1004 判卷（确定性阈值：score ≥ 基线−10pp；分数是证据不是治理判定）。

        返回 (1004 uuid, passed)——不达标 → 调用方走 3002 → 1005（批准后代落）。"""
        if not 0.0 <= score <= 1.0:
            msg = f"score 超界 {score!r}（可回答率 0..1）"
            raise ValueError(msg)
        passed = score >= baseline_score - PASS_MARGIN_PP / 100.0
        draft = EventDraft(
            event_type=C_SCORE, writer_id=session.writer_id, uuid_v7=_uuid(),
            intent=f"compress score {scope_ref} {score:.2f}",
            payload={"scope_ref": scope_ref, "score": score,
                     "baseline_ref": baseline_ref, "per_item": per_item},
        )
        receipt = self._ews.append_event_checked(draft, session)
        return receipt.affected_event_ids[0], passed

    # --- 回滚（1005，D-3；编排● 代落）---

    def rollback(self, related_1002: str, target_view_input_hash: str,
                 approval_ref: str, session: SessionContext) -> str:
        """1005 压缩回滚（**编排代落**：audit 路径 → orchestrator 分片，A7）。

        视图退回原文引用集（target_view_input_hash=原文/上一版视图 hash——
        逐级回退链）；related_1002 关联触发回滚的压缩执行；approval_ref=
        不达标 3002 的批准（批准后代落）。二次压缩回滚目标=上一次压缩后的视图。"""
        if not approval_ref:
            msg = "1005 必经批准链（回滚=治理执行，分数只是证据）"
            raise ValueError(msg)
        payload: dict[str, JSONValue] = {
            "related_1002": related_1002,
            "target_view_input_hash": target_view_input_hash,
            "approval_ref": approval_ref,
        }
        receipt = self._ews.append_event_audit(C_ROLLBACK, payload, session)
        return receipt.affected_event_ids[0]
