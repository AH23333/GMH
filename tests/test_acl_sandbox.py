"""AclSandbox 证人（E1）：ACL 顶上 fail-closed——白名单内放行/外拒绝/
未知 action 拒/未注册 writer 拒/构造校验。
"""

import pytest

from harness.security.sandbox_port import AclRule, AclSandbox


def _sandbox() -> AclSandbox:
    return AclSandbox(
        rules=(
            AclRule(writer_id="worker-a", action="write", pattern="/worktrees/worker-a/*"),
            AclRule(writer_id="worker-a", action="read", pattern="/**"),
            AclRule(writer_id="main", action="write", pattern="/docs/*"),
        ),
    )


def test_allow_within_scope() -> None:
    s = _sandbox()
    assert s.check("worker-a", "write", "/worktrees/worker-a/src.py") is True
    assert s.check("worker-a", "read", "/docs/x.md") is True
    assert s.check("main", "write", "/docs/plan.md") is True


def test_deny_outside_scope() -> None:
    s = _sandbox()
    assert s.check("worker-a", "write", "/docs/plan.md") is False  # 写域外
    assert s.check("main", "write", "/worktrees/worker-a/x") is False


def test_fail_closed_unknown_writer_and_action() -> None:
    s = _sandbox()
    assert s.check("ghost", "write", "/anything") is False  # 未注册 writer
    assert s.check("worker-a", "execute", "/bin/x") is False  # 未知 action
    assert s.check("worker-a", "", "/x") is False


def test_rule_order_allow_requires_explicit_match() -> None:
    """无通配兜底即默认拒绝（fail-closed）：规则未命中路径一律 False。"""
    s = AclSandbox(rules=(AclRule(writer_id="w", action="write", pattern="/exact"),))
    assert s.check("w", "write", "/exact") is True
    assert s.check("w", "write", "/exact/sub") is False  # 精确模式不含子路径


def test_constructor_validates_action() -> None:
    with pytest.raises(ValueError, match="action 非法"):
        AclSandbox(rules=(AclRule(writer_id="w", action="exec", pattern="/"),))
    with pytest.raises(ValueError, match="不得为空"):
        AclSandbox(rules=(AclRule(writer_id="", action="write", pattern="/"),))
