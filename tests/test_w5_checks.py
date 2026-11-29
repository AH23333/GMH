"""W5 触发器四校验收口证人（批次②投影批）。

真源：二次设计 §3.2 触发器四校验规则表——配对（4009 到达须有同 call_id 的
4008，同 writer 分片内）、切点（1002 压缩范围边界不得落在 4008/4009 对之间）、
关闭（4004/4006：前序开启存在 ∧ 无未关闭警告态 ∧ 无积压审批）、唯一性
（H-H1 已装，投影面收口复验）。评审 L84 两平面分立——W5 校验输入一律取自
L2 投影面（QueryService 投影原语族：fold_pair_state / pending_approvals /
frozen_writers，"扫流+HLC 全序+状态折叠"三处重复归一）。

批次②拍板：警告态判定=阻断冻结代理（评审 §3.1 2004 行"阻断触发伴随冻结
3009"——3009 在案无 3010 即未关闭警告态）；切点边界=1002 payload 的
scope_first_hlc/scope_last_hlc（HLC 闭区间，无边界跳过=同唯一性先例）。
"""

from pathlib import Path

import pytest
import uuid_utils

from harness.bootstrap import bootstrap, grant_approval, init_repo, new_session
from harness.protocol.event import EventDraft
from harness.protocol.hlc import HLC
from harness.session import SessionContext
from harness.substrate.writer_registry import WriterSpec
from harness.versioning.event_write_service import PolicyRejected


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    init_repo(root)
    return root


@pytest.fixture()
def app(repo: Path):
    application = bootstrap(repo)
    for writer in ("worker-x", "intermediary"):
        application.registry.register(
            WriterSpec(
                writer_id=writer,
                shard_path=f"events/{writer}.jsonl",
                permission_domain="user",
            )
        )
    return application


@pytest.fixture()
def session(app):
    return new_session(app)


def _draft(event_type: str, writer: str, payload: dict | None = None, **extra) -> EventDraft:
    return EventDraft(
        event_type=event_type,
        writer_id=writer,
        uuid_v7=str(uuid_utils.uuid7()),
        intent="w5-test",
        payload=payload,
        **extra,
    )


def _tool_call(app, writer: str, session: SessionContext) -> str:
    """落 4008（生成型：call_id=自身 uuid、output_kind=tool_call、四元 hash）。"""
    draft = _draft(
        "4008", writer,
        input_hash="1" * 64, model="m", prompt_version="pv",
        output_hash="2" * 64, output_kind="tool_call",
    )
    draft = draft.model_copy(update={"call_id": draft.uuid_v7})
    receipt = app.ews.append_event_checked(draft, session)
    return receipt.affected_event_ids[0]


def _tool_result(app, writer: str, session: SessionContext, call_id: str) -> str:
    draft = _draft(
        "4009", writer, call_id=call_id,
        output_kind="tool_result", output_hash="3" * 64,
    )
    receipt = app.ews.append_event_checked(draft, session)
    return receipt.affected_event_ids[0]


def _event_hlc(app, uuid_v7: str) -> HLC:
    for event in app.query.ordered_events():
        if event.uuid_v7 == uuid_v7:
            return event.hlc
    raise AssertionError(f"事件 {uuid_v7} 不在账")


# --- 投影原语族（QueryService；三处流归并归一）---


class TestProjectionPrimitives:
    def test_fold_pair_state_open_close(self, app, session) -> None:
        """开/关折叠：开后关=关、开无关=开、关后开=开、多 id 并存。"""
        w = session.writer_id
        app.ews.append_event_checked(_draft("4003", w, {"unit_id": "u-1"}), session)
        app.ews.append_event_checked(_draft("4003", w, {"unit_id": "u-2"}), session)
        state = app.query.fold_pair_state("4003", "4004", "unit_id")
        assert state == {"u-1": True, "u-2": True}
        app.ews.append_event_checked(_draft("4004", w, {"unit_id": "u-1"}), session)
        state = app.query.fold_pair_state("4003", "4004", "unit_id")
        assert state == {"u-1": False, "u-2": True}
        app.ews.append_event_checked(_draft("4003", w, {"unit_id": "u-1"}), session)
        state = app.query.fold_pair_state("4003", "4004", "unit_id")
        assert state == {"u-1": True, "u-2": True}  # 关后再开

    def test_pending_approvals_lifecycle(self, app, session) -> None:
        """积压审批：3002 无 3003/3013=pending；回指（批准/否决）即清。"""
        r1 = app.ews.append_event_audit("3002", {"resource": "op"}, session)
        r2 = app.ews.append_event_audit("3002", {"resource": "op2"}, session)
        assert app.query.pending_approvals() == (
            r1.affected_event_ids[0], r2.affected_event_ids[0],
        )
        # 3003 批准回指 r1
        app.ews.append_event_audit(
            "3003", {"approval_required_uuid": r1.affected_event_ids[0]}, session
        )
        pending = app.query.pending_approvals()
        assert r1.affected_event_ids[0] not in pending
        assert r2.affected_event_ids[0] in pending
        # 3013 否决回指 r2
        app.ews.append_event_audit(
            "3013", {"approval_required_uuid": r2.affected_event_ids[0]}, session
        )
        assert app.query.pending_approvals() == ()

    def test_frozen_writers_trail(self, app, session) -> None:
        """冻结视图：3009 无 3010=冻结在案；解冻即清；再冻结末位生效。"""
        target = session.writer_id
        app.ews.append_event_audit("3009", {"target": target}, session)
        assert app.query.frozen_writers() == frozenset({target})
        app.ews.append_event_audit("3010", {"target": target}, session)
        assert app.query.frozen_writers() == frozenset()
        app.ews.append_event_audit("3009", {"target": target}, session)  # 再冻结
        assert app.query.frozen_writers() == frozenset({target})


# --- W5 配对（二次 §3.2 配对行）---


class TestW5Pairing:
    def test_result_with_paired_call_passes(self, app, session) -> None:
        """配对在案：同 writer 同 call_id 的 4008 先落 → 4009 过。"""
        call = _tool_call(app, session.writer_id, session)
        result = _tool_result(app, session.writer_id, session, call)
        assert len(app.query.events_of_type("4009")) == 1
        assert result

    def test_orphan_result_rejected(self, app, session) -> None:
        """无配对 4008 → 拒绝该笔（整笔不落账；孤儿 2006 由检测器侧产出）。"""
        with pytest.raises(ValueError, match="W5 配对"):
            _tool_result(app, session.writer_id, session, "01936b0a-7c00-7000-8000-00000000dead")
        assert app.query.events_of_type("4009") == ()  # 整笔不落账

    def test_cross_writer_call_not_counted(self, app, session) -> None:
        """同 writer 分片内：4008 在别的 writer 分片不算配对。"""
        other = SessionContext(session_id="s-other", writer_id="worker-x")
        call = _tool_call(app, "worker-x", other)
        with pytest.raises(ValueError, match="W5 配对"):
            _tool_result(app, session.writer_id, session, call)

    def test_missing_call_id_rejected(self, app, session) -> None:
        """4009 缺 call_id → 拒绝（工具事件配对键必有）。"""
        draft = _draft(
            "4009", session.writer_id,
            output_kind="tool_result", output_hash="3" * 64,
        )
        with pytest.raises(ValueError, match="W5 配对"):
            app.ews.append_event_checked(draft, session)


# --- W5 切点（二次 §3.2 切点行；批次②裁定边界字段）---


def _compress(app, writer: str, session: SessionContext,
              first: HLC | None, last: HLC | None,
              payload_extra: dict | None = None) -> str:
    payload: dict = {}
    if first is not None:
        payload["scope_first_hlc"] = first.to_json_dict()
    if last is not None:
        payload["scope_last_hlc"] = last.to_json_dict()
    if payload_extra:
        payload.update(payload_extra)
    draft = _draft(
        "1002", writer, payload,
        input_hash="4" * 64, model="m", prompt_version="pv",
        output_hash="5" * 64, output_kind="text",
    )
    receipt = app.ews.append_event_checked(draft, session)
    return receipt.affected_event_ids[0]


class TestW5Cutpoint:
    def test_boundary_splits_pair_rejected(self, app, session) -> None:
        """拆对拒：边界含 call 不含 result（切在 4008/4009 对之间）。"""
        w = session.writer_id
        call = _tool_call(app, w, session)
        result = _tool_result(app, w, session, call)
        call_hlc = _event_hlc(app, call)
        result_hlc = _event_hlc(app, result)
        assert call_hlc < result_hlc
        with pytest.raises(ValueError, match="W5 切点"):
            _compress(app, w, session, call_hlc, call_hlc)  # call 在内、result 在外

    def test_boundary_covering_pair_passes(self, app, session) -> None:
        """不拆对过：边界覆盖整对（call 与 result 都在内）。"""
        w = session.writer_id
        call = _tool_call(app, w, session)
        result = _tool_result(app, w, session, call)
        result_hlc = _event_hlc(app, result)
        _compress(app, w, session, _event_hlc(app, call), result_hlc)

    def test_boundary_excluding_pair_passes(self, app, session) -> None:
        """不拆对过：整对都在界外（边界更早）。"""
        w = session.writer_id
        call = _tool_call(app, w, session)
        _tool_result(app, w, session, call)
        call_hlc = _event_hlc(app, call)
        early = HLC(call_hlc.wall_ms - 10_000, 0)
        _compress(app, w, session, early, early)

    def test_dangling_call_not_applicable(self, app, session) -> None:
        """悬空 call（无配对 result）不适用切点——归配对校验与恢复路径。"""
        w = session.writer_id
        call = _tool_call(app, w, session)
        call_hlc = _event_hlc(app, call)
        _compress(app, w, session, call_hlc, call_hlc)

    def test_no_boundary_skips_check(self, app, session) -> None:
        """无边界跳过（同唯一性"无 id 不校验"先例——EWS 直落 1002）。"""
        _compress(app, session.writer_id, session, None, None)

    def test_malformed_boundary_rejected(self, app, session) -> None:
        """边界形坏拒（fail-closed：给了边界即须形对，防逃校验）。"""
        w = session.writer_id
        payload = {
            "scope_first_hlc": {"wall_ms": "x", "logical": 0},
            "scope_last_hlc": {"wall_ms": 1, "logical": 0},
        }
        draft = _draft(
            "1002", w, payload,
            input_hash="4" * 64, model="m", prompt_version="pv",
            output_hash="5" * 64, output_kind="text",
        )
        with pytest.raises(ValueError, match="形坏"):
            app.ews.append_event_checked(draft, session)


# --- W5 关闭（二次 §3.2 关闭行；警告态=阻断冻结代理拍板）---


class TestW5Closure:
    def test_close_without_prior_open_rejected(self, app, session) -> None:
        """无前序开启 → 拒绝关闭（可修复重试）。"""
        w = session.writer_id
        with pytest.raises(ValueError, match="W5 关闭"):
            app.ews.append_event_checked(_draft("4004", w, {"unit_id": "u-9"}), session)
        assert app.query.events_of_type("4004") == ()

    def test_close_after_open_passes(self, app, session) -> None:
        """前序开启在案 → 关闭过；再关拒（已关闭，同 W5 唯一性折叠态）。"""
        w = session.writer_id
        app.ews.append_event_checked(_draft("4003", w, {"unit_id": "u-1"}), session)
        app.ews.append_event_checked(_draft("4004", w, {"unit_id": "u-1"}), session)
        with pytest.raises(ValueError, match="W5 关闭"):
            app.ews.append_event_checked(_draft("4004", w, {"unit_id": "u-1"}), session)

    def test_close_batch_same_shape(self, app, session) -> None:
        """批次同形：4005 开 → 4006 关过；无开直关拒。"""
        w = session.writer_id
        with pytest.raises(ValueError, match="W5 关闭"):
            app.ews.append_event_checked(_draft("4006", w, {"batch_id": "b-1"}), session)
        app.ews.append_event_checked(_draft("4005", w, {"batch_id": "b-1"}), session)
        app.ews.append_event_checked(_draft("4006", w, {"batch_id": "b-1"}), session)

    def test_close_with_frozen_writer_rejected(self, app, session) -> None:
        """冻结保留集（评审 §2.1 3009）：冻结在案的 checked 写（非保留字母）
        → PDP deny（writer-suspended，PEP 先于 W5）；解冻（3010）后可关
        （可修复重试闭环）。"""
        w = session.writer_id
        app.ews.append_event_checked(_draft("4003", w, {"unit_id": "u-1"}), session)
        app.ews.append_event_audit("3009", {"target": w}, session)
        with pytest.raises(PolicyRejected) as excinfo:
            app.ews.append_event_checked(_draft("4004", w, {"unit_id": "u-1"}), session)
        assert excinfo.value.decision.reason_code == "writer-suspended"
        app.ews.append_event_audit("3010", {"target": w}, session)  # 解冻=修复
        app.ews.append_event_checked(_draft("4004", w, {"unit_id": "u-1"}), session)

    def test_close_frozen_arm_via_approval_ref(self, app, session) -> None:
        """W5 冻结臂经批准链可达：带 approval_ref 的关闭跳过 PDP（批准即
        人工判定）→ 仍被 W5"冻结在案未解除"拒——批准不清警告态，修复=解冻；
        W5 拒于落账前 → ref 未消费，解冻后同 ref 重提交过。"""
        w = session.writer_id
        app.ews.append_event_checked(_draft("4003", w, {"unit_id": "u-1"}), session)
        app.ews.append_event_audit("3009", {"target": w}, session)
        required = app.ews.append_event_audit(
            "3002", {"resource": "op", "event_uuid_v7": "u-1-close"}, session
        )
        ref = grant_approval(app, session, required.affected_event_ids[0])
        assert ref is not None
        with pytest.raises(ValueError, match="冻结在案未解除"):
            app.ews.append_event_checked(
                _draft("4004", w, {"unit_id": "u-1"}, approval_ref=ref), session
            )
        app.ews.append_event_audit("3010", {"target": w}, session)  # 解冻=修复
        app.ews.append_event_checked(
            _draft("4004", w, {"unit_id": "u-1"}, approval_ref=ref), session
        )

    def test_close_with_pending_approval_rejected(self, app, session) -> None:
        """积压审批（3002 无 3003/3013）→ 拒绝关闭；处理后可关。"""
        w = session.writer_id
        app.ews.append_event_checked(_draft("4003", w, {"unit_id": "u-2"}), session)
        pending = app.ews.append_event_audit("3002", {"resource": "op"}, session)
        with pytest.raises(ValueError, match="积压审批"):
            app.ews.append_event_checked(_draft("4004", w, {"unit_id": "u-2"}), session)
        app.ews.append_event_audit(
            "3003", {"approval_required_uuid": pending.affected_event_ids[0]}, session
        )
        app.ews.append_event_checked(_draft("4004", w, {"unit_id": "u-2"}), session)

    def test_close_no_identifier_skips(self, app, session) -> None:
        """无 id 值不校验（schema 面职责，同唯一性先例）。"""
        app.ews.append_event_checked(_draft("4004", session.writer_id), session)
        assert len(app.query.events_of_type("4004")) == 1


# --- W5 唯一性投影面收口复验（H-H1 行为回归）---


class TestW5UniquenessViaProjection:
    def test_uniqueness_still_enforced(self, app, session) -> None:
        """投影面收口后唯一性行为不变：未关闭同类冲突拒、跨 writer 全局。"""
        w = session.writer_id
        app.ews.append_event_checked(_draft("4003", w, {"unit_id": "u-x"}), session)
        with pytest.raises(ValueError, match="W5 唯一性"):
            app.ews.append_event_checked(_draft("4003", w, {"unit_id": "u-x"}), session)
        other = SessionContext(session_id="s-o", writer_id="intermediary")
        app.ews.append_event_checked(
            _draft("4003", "intermediary", {"unit_id": "u-y"}), other
        )
        with pytest.raises(ValueError, match="W5 唯一性"):
            app.ews.append_event_checked(
                _draft("4003", w, {"unit_id": "u-y"}), session
            )
