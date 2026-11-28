"""2xxx 警告产线+Router 装配证人（批次 H-H2）。

真源：盘点 DM-06（真值表三件套"会查行、不会产事件"→产线接线）、
DM-07（route_decision 无自动生产者→装配接线）；payload 契约=二次 §3.4
（2001/2002/2004 携 truth_table_row={kind, count, evidence_refs[]}+行快照）。
"""

from pathlib import Path

import pytest

from harness.bootstrap import bootstrap, init_repo, new_session
from harness.governance.router import Router
from harness.governance.warning_engine import emit_truth_table_result
from harness.versioning.event_write_service import PolicyRejected


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    init_repo(root)
    return root


@pytest.fixture()
def app(repo: Path):
    application = bootstrap(repo)
    return application


# --- DM-06 产线：评估+落结果事件一体 ---


def test_pipeline_emits_2001_unverified(app) -> None:
    session = new_session(app)
    event_id = emit_truth_table_result(
        app.ews, session,
        claims=0, suspect=1, dispatched=0, verdict=None,
        evidence_refs=("sha256:" + "a" * 64,),
    )
    assert event_id is not None
    events = app.query.events_of_type("2001")
    assert len(events) == 1
    row = events[0].payload["truth_table_row"]
    assert row["kind"] == "unverified"
    assert row["count"] == 1
    assert row["evidence_refs"] == ["sha256:" + "a" * 64]
    assert row["claims"] == 0
    assert row["suspect"] == 1
    assert row["dispatched"] == 0
    assert row["verdict"] is None


def test_pipeline_emits_2002_dissent(app) -> None:
    session = new_session(app)
    event_id = emit_truth_table_result(
        app.ews, session, claims=1, suspect=0, dispatched=0, verdict=None
    )
    assert event_id is not None
    events = app.query.events_of_type("2002")
    assert len(events) == 1
    assert events[0].payload["truth_table_row"]["kind"] == "dissent"


def test_pipeline_emits_2004_block(app) -> None:
    session = new_session(app)
    event_id = emit_truth_table_result(
        app.ews, session, claims=1, suspect=1, dispatched=0, verdict=None
    )
    assert event_id is not None
    events = app.query.events_of_type("2004")
    assert len(events) == 1
    assert events[0].payload["truth_table_row"]["kind"] == "block"


def test_pipeline_pass_and_pending_no_event(app) -> None:
    session = new_session(app)
    assert emit_truth_table_result(
        app.ews, session, claims=0, suspect=0, dispatched=0, verdict=None
    ) is None  # pass 放行不落
    assert emit_truth_table_result(
        app.ews, session, claims=0, suspect=1, dispatched=1, verdict=None
    ) is None  # pending 挂起不落
    for code in ("2001", "2002", "2004"):
        assert app.query.events_of_type(code) == ()


def test_pipeline_checked_path_pep_deny(app) -> None:
    """落账走 checked（自落臂）：未授权 writer 被 PEP 拒即产线未决。"""
    app.registry.register(
        _spec("outsider")
    )
    from harness.session import SessionContext

    outsider = SessionContext(session_id="s-o", writer_id="outsider")
    with pytest.raises(PolicyRejected):
        emit_truth_table_result(
            app.ews, outsider,
            claims=0, suspect=1, dispatched=0, verdict=None,
        )


def _spec(writer: str):
    from harness.substrate.writer_registry import WriterSpec

    return WriterSpec(
        writer_id=writer, shard_path=f"events/{writer}.jsonl", permission_domain="user"
    )


# --- DM-07 装配接线：Router 进 App（阶段 0=default 自路由）---


def test_router_wired_into_app(app) -> None:
    assert isinstance(app.router, Router)
    session = new_session(app)
    target = app.router.decide("anything", session)
    assert target == "main"  # 无规则=default（writer_id）自路由
    events = app.query.events_of_type("0001")
    assert len(events) == 1
    assert events[0].payload["key"] == "anything"
    assert events[0].payload["target"] == "main"
    assert events[0].payload["matched_rule"] == "default"
