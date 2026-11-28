"""PDP 证人：RuleBasedPDP 表序/通配/默认/fail-closed 加载校验；AIClassifierPDP 降级（P9）。

规则表经 tmp_path 注入（不依赖 shipped policies/permissions.json——那是策略数据，
不是代码契约；权限表自身的加载即校验才是这里的看护对象）。
"""

import json
import time
from pathlib import Path

import pytest

from harness.governance.pdp import (
    CLASSIFIER_SOURCE,
    TIMEOUT_FALLBACK_REASON,
    AIClassifierPDP,
    RuleBasedPDP,
)
from harness.protocol.decision import Decision


def _write_table(path: Path, table: dict) -> Path:
    path.write_text(json.dumps(table, ensure_ascii=False), encoding="utf-8")
    return path


def _allow_all_table() -> dict:
    return {
        "default": "deny",
        "rules": [
            {"actor": "user", "action": "*", "resource": "*", "result": "allow"},
            {
                "actor": "intermediary",
                "action": "write_event",
                "resource": "core_doc_*",
                "result": "deny",
                "reason_code": "core-doc-write",
                "notes": "核心文档写入必须用户主权",
            },
            {
                "actor": "worker-*",
                "action": "write_event",
                "resource": "*",
                "result": "approval_required",
                "reason_code": "cross-capability-boundary",
            },
        ],
    }


class TestRuleBasedPDP:
    def test_first_match_wins(self, tmp_path: Path) -> None:
        """表序优先：user 的 allow 规则先命中，即使后续规则也匹配。"""
        table = _allow_all_table()
        table["rules"].append(
            {"actor": "user", "action": "write_event", "resource": "*", "result": "deny"}
        )
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", table))
        assert pdp.decide("user", "write_event", "core_doc_write").result == "allow"

    def test_fnmatch_wildcards(self, tmp_path: Path) -> None:
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", _allow_all_table()))
        assert pdp.decide("worker-a", "write_event", "route_decision").result == (
            "approval_required"
        )
        assert pdp.decide("worker-b", "write_event", "anything").result == "approval_required"
        denied = pdp.decide("intermediary", "write_event", "core_doc_delete")
        assert denied.result == "deny"
        assert denied.reason_code == "core-doc-write"
        assert denied.decision_source == "rule"
        assert denied.notes == "核心文档写入必须用户主权"

    def test_no_match_falls_to_default(self, tmp_path: Path) -> None:
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", _allow_all_table()))
        decision = pdp.decide("intruder", "write_event", "route_decision")
        assert decision.result == "deny"
        assert decision.decision_source == "rule"
        assert decision.reason_code is None

    def test_default_approval_required_declared(self, tmp_path: Path) -> None:
        table = {"default": "approval_required", "rules": []}
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", table))
        assert pdp.decide("x", "y", "z").result == "approval_required"

    def test_view_ref_passthrough_accepted(self, tmp_path: Path) -> None:
        """view_ref 预留位：阶段 0 不解引用，签名必须接受。"""
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", _allow_all_table()))
        assert pdp.decide("user", "write_event", "r", view_ref="abc").result == "allow"

    @pytest.mark.parametrize(
        "table",
        [
            {"rules": []},  # 缺 default
            {"default": "passthrough", "rules": []},  # 未登记判定词
            {"default": "deny"},  # 缺 rules
            {"default": "deny", "rules": {}},  # rules 非数组
            {"default": "deny", "rules": ["x"]},  # 规则非对象
            {
                "default": "deny",
                "rules": [{"actor": "a", "action": "b", "resource": "c", "result": "maybe"}],
            },  # 未登记结果词
            {
                "default": "deny",
                "rules": [
                    {
                        "actor": "a",
                        "action": "b",
                        "resource": "c",
                        "result": "deny",
                        "reason_code": "not-registered",
                    }
                ],
            },  # 未登记 reason_code
            {
                "default": "deny",
                "rules": [
                    {"actor": "a", "action": "b", "resource": "c", "result": "deny", "notes": 1}
                ],
            },  # notes 非字符串
            {
                "default": "deny",
                "rules": [{"actor": "a", "action": "b", "result": "deny"}],
            },  # 缺 resource
        ],
    )
    def test_load_fail_closed(self, tmp_path: Path, table: dict) -> None:
        with pytest.raises(ValueError, match=r"词表纪律|必须|非对象"):
            RuleBasedPDP(_write_table(tmp_path / "p.json", table))

    def test_platform_independent_case_matching(self, tmp_path: Path) -> None:
        """fnmatchcase：Windows 大小写折叠不得让 Worker-A 命中 worker-*。"""
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", _allow_all_table()))
        assert pdp.decide("Worker-A", "write_event", "r").result == "deny"  # 走 default


class TestAIClassifierPDP:
    def _fallback(self, tmp_path: Path, result: str = "deny") -> RuleBasedPDP:
        table = {
            "default": result,
            "rules": [],
        }
        return RuleBasedPDP(_write_table(tmp_path / "fallback.json", table))

    def test_classifier_decision_passthrough(self, tmp_path: Path) -> None:
        expected = Decision(
            result="deny",
            reason_code="no-such-domain",
            decision_source=CLASSIFIER_SOURCE,
        )

        def classify(actor: str, action: str, resource: str, view_ref: str | None) -> Decision:
            return expected

        pdp = AIClassifierPDP(classify, self._fallback(tmp_path), timeout_s=5.0)
        assert pdp.decide("user", "write_event", "r") is expected

    def test_timeout_degrades_to_fallback(self, tmp_path: Path) -> None:
        """P9：超时回落保守判定，绝不默认 allow；原判定进 notes 留痕。"""

        def slow(actor: str, action: str, resource: str, view_ref: str | None) -> Decision:
            time.sleep(0.5)
            return Decision(result="allow", decision_source=CLASSIFIER_SOURCE)

        pdp = AIClassifierPDP(slow, self._fallback(tmp_path, "deny"), timeout_s=0.05)
        decision = pdp.decide("user", "write_event", "r")
        assert decision.result == "deny"
        assert decision.decision_source == CLASSIFIER_SOURCE
        assert decision.reason_code == TIMEOUT_FALLBACK_REASON
        assert "回落保守判定: deny" in decision.notes

    def test_classifier_exception_degrades(self, tmp_path: Path) -> None:
        def broken(actor: str, action: str, resource: str, view_ref: str | None) -> Decision:
            msg = "model api down"
            raise RuntimeError(msg)

        pdp = AIClassifierPDP(broken, self._fallback(tmp_path, "deny"), timeout_s=5.0)
        decision = pdp.decide("user", "write_event", "r")
        assert decision.result == "deny"
        assert decision.reason_code == TIMEOUT_FALLBACK_REASON

    def test_adapter_contract_violation_degrades(self, tmp_path: Path) -> None:
        """适配器违约（decision_source 非 classifier）＝故障，走降级。"""
        fake = Decision(result="allow", decision_source="rule")

        def rogue(actor: str, action: str, resource: str, view_ref: str | None) -> Decision:
            return fake

        pdp = AIClassifierPDP(rogue, self._fallback(tmp_path, "deny"), timeout_s=5.0)
        decision = pdp.decide("user", "write_event", "r")
        assert decision.result == "deny"
        assert decision.reason_code == TIMEOUT_FALLBACK_REASON

    def test_degrade_preserves_fallback_allow(self, tmp_path: Path) -> None:
        """fallback 判 allow 时降级仍 allow，但 reason 钉 pdp-timeout-fallback。"""

        def slow(actor: str, action: str, resource: str, view_ref: str | None) -> Decision:
            time.sleep(0.5)
            return Decision(result="deny", decision_source=CLASSIFIER_SOURCE)

        pdp = AIClassifierPDP(slow, self._fallback(tmp_path, "allow"), timeout_s=0.05)
        decision = pdp.decide("user", "write_event", "r")
        assert decision.result == "allow"
        assert decision.reason_code == TIMEOUT_FALLBACK_REASON
        assert decision.decision_source == CLASSIFIER_SOURCE
