"""SessionContext 证人：frozen、字段完备、最小构造默认可空（蓝图 §3 行）。"""

from dataclasses import FrozenInstanceError

import pytest

from harness.session import SessionContext


def test_frozen_immutable() -> None:
    ctx = SessionContext(session_id="s1", writer_id="intermediary")
    with pytest.raises(FrozenInstanceError):
        ctx.writer_id = "worker-a"  # type: ignore[misc]


def test_full_fields() -> None:
    ctx = SessionContext(
        session_id="s1",
        writer_id="worker-a",
        unit_id="u1",
        batch_id="b1",
        slider="gatekeeper",
    )
    assert (ctx.session_id, ctx.writer_id, ctx.unit_id, ctx.batch_id, ctx.slider) == (
        "s1",
        "worker-a",
        "u1",
        "b1",
        "gatekeeper",
    )


def test_minimal_defaults_none() -> None:
    ctx = SessionContext(session_id="s1", writer_id="user")
    assert ctx.unit_id is None
    assert ctx.batch_id is None
    assert ctx.slider is None


def test_value_equality() -> None:
    a = SessionContext(session_id="s", writer_id="w")
    b = SessionContext(session_id="s", writer_id="w")
    assert a == b
    assert hash(a) == hash(b)
