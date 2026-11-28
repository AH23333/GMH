"""slider 档位校验+会话绑定证人（批次 H-H3）。

真源：盘点 DM-01（slider 零消费→阶段 0 受控档位：封闭词表 fail-closed
校验，行为注入=P24 拍板位不臆造）、DM-02（unit/batch 与 SessionContext
无一致性绑定→绑定校验：声明须对应账上开启未关闭的同类）。
"""

from pathlib import Path

import pytest
import uuid_utils

from harness.bootstrap import bootstrap, init_repo, new_session, validate_session_binding
from harness.protocol.event import EventDraft
from harness.session import SLIDER_LEVELS, SessionContext, validate_slider


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    init_repo(root)
    return root


@pytest.fixture()
def app(repo: Path):
    application = bootstrap(repo)
    return application


def _open_unit(app, value: str, id_key: str = "unit_id", word: str = "4003") -> None:
    session = new_session(app)
    app.ews.append_event_checked(
        EventDraft(
            event_type=word,
            writer_id=session.writer_id,
            uuid_v7=str(uuid_utils.uuid7()),
            intent="test-open",
            payload={id_key: value},
        ),
        session,
    )


# --- DM-01：滑轨档位封闭词表（阶段 0 受控）---


def test_slider_levels_closed_vocab() -> None:
    assert SLIDER_LEVELS == ("auto", "gatekeeper", "manual")


@pytest.mark.parametrize("level", ["auto", "gatekeeper", "manual"])
def test_slider_valid_level_accepted(level: str) -> None:
    assert validate_slider(level) == level
    ctx = SessionContext(session_id="s", writer_id="main", slider=level)
    assert ctx.slider == level


def test_slider_none_allowed() -> None:
    assert validate_slider(None) is None
    assert SessionContext(session_id="s", writer_id="main").slider is None


def test_slider_invalid_level_rejected() -> None:
    with pytest.raises(ValueError, match="封闭词表"):
        validate_slider("yolo")
    with pytest.raises(ValueError, match="封闭词表"):
        SessionContext(session_id="s", writer_id="main", slider="full-auto")


# --- DM-02：unit/batch 与账上一致性绑定 ---


def test_binding_declared_unit_without_ledger_rejected(app) -> None:
    session = new_session(app)
    bound = SessionContext(
        session_id=session.session_id, writer_id=session.writer_id, unit_id="ghost"
    )
    with pytest.raises(ValueError, match="DM-02 绑定"):
        validate_session_binding(app, bound)


def test_binding_open_unit_accepted_then_close_rejects(app) -> None:
    session = new_session(app)
    _open_unit(app, "u-1")
    bound = SessionContext(
        session_id=session.session_id, writer_id=session.writer_id, unit_id="u-1"
    )
    validate_session_binding(app, bound)  # 开启态过

    _close = EventDraft(
        event_type="4004",
        writer_id=session.writer_id,
        uuid_v7=str(uuid_utils.uuid7()),
        intent="test-close",
        payload={"unit_id": "u-1"},
    )
    app.ews.append_event_checked(_close, session)
    with pytest.raises(ValueError, match="DM-02 绑定"):  # 关闭后拒
        validate_session_binding(app, bound)


def test_binding_batch_same_shape(app) -> None:
    session = new_session(app)
    _open_unit(app, "b-1", id_key="batch_id", word="4005")
    bound = SessionContext(
        session_id=session.session_id, writer_id=session.writer_id, batch_id="b-1"
    )
    validate_session_binding(app, bound)

    closed = EventDraft(
        event_type="4006",
        writer_id=session.writer_id,
        uuid_v7=str(uuid_utils.uuid7()),
        intent="test-close",
        payload={"batch_id": "b-1"},
    )
    app.ews.append_event_checked(closed, session)
    with pytest.raises(ValueError, match="DM-02 绑定"):
        validate_session_binding(app, bound)


def test_binding_undeclared_ids_skipped(app) -> None:
    session = new_session(app)
    validate_session_binding(app, session)  # unit/batch 均 None 不校验
