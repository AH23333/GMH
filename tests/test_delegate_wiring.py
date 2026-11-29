"""委派装配接线与 W5 唯一性证人（批次 H-H1）。

真源：二次设计 §3.2 触发器四校验表——唯一性（4003/4005 的 unit_id/batch_id
不得与未关闭的同类冲突，拒绝开启）；G-G1 item 15 遗留①——SessionRuntime 与
DelegateRuntime.worker_alive 谓词的装配接线（bootstrap 装配 DelegateRuntime，
worker_alive=SessionRuntime.is_alive 锁态信号源）。
"""

from pathlib import Path

import pytest
import uuid_utils

from harness.bootstrap import bootstrap, init_repo
from harness.protocol.event import EventDraft
from harness.runtime.delegate_runtime import DelegateRuntime, DelegationState
from harness.runtime.session_runtime import SessionRuntime
from harness.session import SessionContext
from harness.substrate.writer_registry import WriterSpec


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    init_repo(root)
    return root


@pytest.fixture()
def app(repo: Path):
    application = bootstrap(repo)
    for writer in ("intermediary", "worker-1"):
        application.registry.register(
            WriterSpec(
                writer_id=writer,
                shard_path=f"events/{writer}.jsonl",
                permission_domain="user",
            )
        )
    return application


def _session(writer: str) -> SessionContext:
    return SessionContext(session_id=f"s-{writer}", writer_id=writer)


def _draft(event_type: str, writer: str, payload: dict) -> EventDraft:
    return EventDraft(
        event_type=event_type,
        writer_id=writer,
        uuid_v7=str(uuid_utils.uuid7()),
        intent="test",
        payload=payload,
    )


def _open(app, writer: str, id_key: str, value: str, word: str = "4003") -> None:
    app.ews.append_event_checked(_draft(word, writer, {id_key: value}), _session(writer))


# --- W5 唯一性（二次 §3.2 四校验表·唯一性行）---


def test_w5_rejects_duplicate_open_unit(app) -> None:
    _open(app, "intermediary", "unit_id", "u-1")
    with pytest.raises(ValueError, match="W5 唯一性"):
        _open(app, "intermediary", "unit_id", "u-1")
    assert len(app.query.events_of_type("4003")) == 1  # 拒绝=整笔不落账


def test_w5_reopen_after_close_allowed(app) -> None:
    _open(app, "intermediary", "unit_id", "u-1")
    app.ews.append_event_checked(
        _draft("4004", "intermediary", {"unit_id": "u-1"}), _session("intermediary")
    )
    _open(app, "intermediary", "unit_id", "u-1")  # 关闭后可再开
    assert len(app.query.events_of_type("4003")) == 2


def test_w5_batch_id_same_shape(app) -> None:
    _open(app, "intermediary", "batch_id", "b-1", word="4005")
    with pytest.raises(ValueError, match="W5 唯一性"):
        _open(app, "intermediary", "batch_id", "b-1", word="4005")
    app.ews.append_event_checked(
        _draft("4006", "intermediary", {"batch_id": "b-1"}), _session("intermediary")
    )
    _open(app, "intermediary", "batch_id", "b-1", word="4005")  # 关批后可再开


def test_w5_cross_writer_conflict(app) -> None:
    """同 unit_id 跨分片冲突亦拒（唯一性=全局，W5 扫全流按 HLC 归并）。"""
    _open(app, "intermediary", "unit_id", "u-x")
    with pytest.raises(ValueError, match="W5 唯一性"):
        _open(app, "main", "unit_id", "u-x")  # main all: 段全放行，仍受 W5 拦


def test_w5_no_identifier_skips_check(app) -> None:
    """无 id 值不校验（schema 面职责，W5 只管同类冲突）。"""
    _open(app, "intermediary", "unit_id", "")  # 空 id 放行
    _open(app, "intermediary", "unit_id", "")  # 不冲突


def test_w5_distinct_ids_independent(app) -> None:
    _open(app, "intermediary", "unit_id", "u-1")
    _open(app, "intermediary", "unit_id", "u-2")  # 不同 id 无冲突


# --- DelegateRuntime 装配接线（G-G1 item 15 遗留①）---


def test_bootstrap_wires_delegate(app) -> None:
    assert isinstance(app.delegate, DelegateRuntime)
    assert app.delegate.state_of("unknown") is None


def test_delegator_check_wired_to_pdp(app) -> None:
    """delegator_check 收口（批次③）：4010 发起权=PDP 判 d@delegate。

    starter 域表：intermediary 行持 delegate:d（评审 §2 中介行）→ open 过；
    worker-* 行无 delegate 段 → PDP deny → 守卫拒。
    """
    taskbook = app.content_store.put(b"taskbook", "text")
    did = app.delegate.open(
        taskbook.hash, "worker-1", str(uuid_utils.uuid7()), _session("intermediary")
    )
    assert app.delegate.state_of(did) == DelegationState.DRAFT
    with pytest.raises(ValueError, match="无 delegate 段"):
        app.delegate.open(
            taskbook.hash, "worker-1", str(uuid_utils.uuid7()), _session("worker-1")
        )


def test_worker_alive_wired_to_session_runtime(app, repo: Path) -> None:
    """accept 守卫=SessionRuntime.is_alive 锁态：worker 无活会话即拒。"""
    taskbook = app.content_store.put(b"taskbook", "text")
    did = app.delegate.open(
        taskbook.hash, "worker-1", str(uuid_utils.uuid7()), _session("intermediary")
    )
    assert app.delegate.state_of(did) == DelegationState.DRAFT
    with pytest.raises(ValueError, match="不活跃"):
        app.delegate.accept(did, _session("worker-1"))  # 无锁 → 守卫拒
    assert app.delegate.state_of(did) == DelegationState.DRAFT

    lock = SessionRuntime(repo).acquire("worker-1")  # 拉起 worker 会话
    try:
        accepted, _context = app.delegate.accept(did, _session("worker-1"))
        assert accepted
        assert app.delegate.state_of(did) == DelegationState.ACTIVE
    finally:
        lock.release()


def test_taskbook_exists_wired_to_object_store(app, repo: Path) -> None:
    """open 守卫=任务书已入对象库（objects/ 存在判定；逃逸形恒 False）。"""
    taskbook = app.content_store.put(b"taskbook", "text")
    did = app.delegate.open(
        taskbook.hash, "worker-1", str(uuid_utils.uuid7()), _session("intermediary")
    )
    assert app.delegate.state_of(did) == DelegationState.DRAFT

    with pytest.raises(ValueError, match="任务书未入对象库"):
        app.delegate.open(
            "sha256:" + "0" * 64, "worker-1", str(uuid_utils.uuid7()),
            _session("intermediary"),
        )
    with pytest.raises(ValueError, match="任务书未入对象库"):  # 路径逃逸形 fail-closed
        app.delegate.open(
            "../policies/permissions.json", "worker-1", str(uuid_utils.uuid7()),
            _session("intermediary"),
        )
