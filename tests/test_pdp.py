"""PDP 证人：RuleBasedPDP 域段查询/两封闭表拒载/冻结保留集；AIClassifierPDP 降级（P9）。

域表经 tmp_path 注入（不依赖 shipped policies/permissions.json——那是策略数据，
不是代码契约；权限表自身的加载即校验与域段查询语义才是这里的看护对象）。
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


def _domain_table() -> dict:
    """域表样例（评审 §2 形）：user=all 简写行；intermediary/worker-*=分段行。"""
    return {
        "default": "deny",
        "actors": {
            "user": {"all": "rwmdxscgaoyG"},
            "intermediary": {
                "self": "rwmxcGg",
                "task": "rw",
                "delegate": "d",
            },
            "worker-*": {
                "self": "rwmxc",
                "task": "rw",
            },
        },
    }


class TestRuleBasedPDP:
    def test_segment_hit_and_letter_miss(self, tmp_path: Path) -> None:
        """域段查询：查 actor 域段 ∧ 段内字母（评审 §2 判定映射）。"""
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", _domain_table()))
        assert pdp.decide("worker-a", "w", "self").result == "allow"
        assert pdp.decide("worker-a", "c", "self").result == "allow"
        assert pdp.decide("worker-a", "w", "task").result == "allow"
        assert pdp.decide("worker-a", "d", "self").result == "deny"  # 段内字母缺
        assert pdp.decide("intermediary", "d", "delegate").result == "allow"

    def test_all_segment_covers_any_registered_domain(self, tmp_path: Path) -> None:
        """all: 段=全域简写：任一已登记域/字母查询均 allow。"""
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", _domain_table()))
        for action, resource in (
            ("w", "self"),
            ("x", "tools:mcp"),
            ("G", "git"),
            ("s", "view"),
        ):
            assert pdp.decide("user", action, resource).result == "allow"

    def test_all_segment_skips_letter_validation(self, tmp_path: Path) -> None:
        """all: 段跳字母校验（对账约定）：非字母串可载且全域放行。"""
        table = {"default": "deny", "actors": {"user": {"all": "整段为用户全域简写"}}}
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", table))
        assert pdp.decide("user", "w", "self").result == "allow"

    def test_missing_segment_denies_no_such_domain(self, tmp_path: Path) -> None:
        """段不存在即拒（评审 §7"新拒绝原因 无此域"）。"""
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", _domain_table()))
        decision = pdp.decide("worker-a", "w", "unit")
        assert decision.result == "deny"
        assert decision.reason_code == "no-such-domain"

    def test_unknown_query_domain_denied_even_for_all_holders(self, tmp_path: Path) -> None:
        """查询域名未登记即拒：all 持有者亦拒（域名封闭集 fail-closed）。"""
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", _domain_table()))
        decision = pdp.decide("user", "w", "nope")
        assert decision.result == "deny"
        assert decision.reason_code == "no-such-domain"

    def test_resource_path_suffix_is_parsed_not_matched(self, tmp_path: Path) -> None:
        """资源=域@路径：@ 后缀仅解析（阶段 0 路径限定符不实施）。"""
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", _domain_table()))
        assert (
            pdp.decide("worker-a", "w", "self@events/worker-a.jsonl").result == "allow"
        )
        assert pdp.decide("worker-a", "w", "unit@x").reason_code == "no-such-domain"

    def test_unregistered_action_letter_denied(self, tmp_path: Path) -> None:
        """动作字母未登记即拒（字母封闭集 fail-closed，先登记后使用）。"""
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", _domain_table()))
        decision = pdp.decide("worker-a", "Q", "self")
        assert decision.result == "deny"
        assert decision.reason_code is None

    def test_first_match_wins(self, tmp_path: Path) -> None:
        """主体行表序首个命中即赢：worker-special 特例行排在 worker-* 前则胜。"""
        table = _domain_table()
        table["actors"] = {
            "worker-special": {"self": "r"},
            "worker-*": {"self": "rwmxc"},
        }
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", table))
        assert pdp.decide("worker-special", "w", "self").result == "deny"  # 特例行先中
        assert pdp.decide("worker-other", "w", "self").result == "allow"

    def test_no_match_falls_to_default(self, tmp_path: Path) -> None:
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", _domain_table()))
        decision = pdp.decide("intruder", "w", "self")
        assert decision.result == "deny"
        assert decision.decision_source == "rule"
        assert decision.reason_code is None

    def test_default_allow_declared(self, tmp_path: Path) -> None:
        table = {"default": "allow", "actors": {}}
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", table))
        assert pdp.decide("x", "w", "self").result == "allow"

    def test_view_ref_passthrough_accepted(self, tmp_path: Path) -> None:
        """view_ref 预留位：阶段 0 不解引用，签名必须接受。"""
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", _domain_table()))
        assert pdp.decide("user", "w", "self", view_ref="abc").result == "allow"

    def test_frozen_role_state_retains_letters(self, tmp_path: Path) -> None:
        """冻结保留集（评审 §2.1 3009）：frozen 态非保留字母 deny
        （writer-suspended），保留字母（r,m）照常查段。"""
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", _domain_table()))
        pdp.bind_role_state(
            lambda writer: "frozen" if writer in ("worker-a", "user") else "normal"
        )
        denied = pdp.decide("worker-a", "w", "self")
        assert denied.result == "deny"
        assert denied.reason_code == "writer-suspended"
        assert pdp.decide("worker-a", "r", "self").result == "allow"
        assert pdp.decide("worker-a", "m", "self").result == "allow"
        assert pdp.decide("worker-b", "w", "self").result == "allow"  # 未冻结照常
        denied_all = pdp.decide("user", "w", "self")  # all 持有者同受冻结截断
        assert denied_all.reason_code == "writer-suspended"

    def test_role_state_unbound_keeps_plain_semantics(self, tmp_path: Path) -> None:
        """未绑 role_state（纯表判定，无冻结投影）：无 writer-suspended 路径。"""
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", _domain_table()))
        assert pdp.decide("worker-a", "w", "self").result == "allow"

    def test_segments_of_returns_row_snapshot(self, tmp_path: Path) -> None:
        """segments_of：匹配行快照（3009 置空前快照构造）；未匹配返回 None。"""
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", _domain_table()))
        snapshot = pdp.segments_of("worker-a")
        assert snapshot == {"self": "rwmxc", "task": "rw"}
        snapshot["self"] = "tampered"
        assert pdp.segments_of("worker-a") == {"self": "rwmxc", "task": "rw"}  # 副本
        assert pdp.segments_of("intruder") is None

    @pytest.mark.parametrize(
        "table",
        [
            {},  # 缺 default
            {"default": "approval_required", "actors": {}},  # 域表两值语义拒载
            {"default": "passthrough", "actors": {}},  # 未登记 default 词
            {"default": "deny"},  # 缺 actors
            {"default": "deny", "actors": []},  # actors 非对象
            {"default": "deny", "actors": {"a": "b"}},  # 主体段非对象
            {"default": "deny", "actors": {"a": {"nope": "r"}}},  # 未登记域名
            {"default": "deny", "actors": {"a": {"self": "Q"}}},  # 未登记字母
            {"default": "deny", "actors": {"a": {"self": 1}}},  # 段字母非字符串
        ],
    )
    def test_load_fail_closed(self, tmp_path: Path, table: dict) -> None:
        with pytest.raises(ValueError, match=r"必须|未登记|域表|两值语义"):
            RuleBasedPDP(_write_table(tmp_path / "p.json", table))

    def test_platform_independent_case_matching(self, tmp_path: Path) -> None:
        """fnmatchcase：Windows 大小写折叠不得让 Worker-A 命中 worker-*。"""
        pdp = RuleBasedPDP(_write_table(tmp_path / "p.json", _domain_table()))
        assert pdp.decide("Worker-A", "w", "self").result == "deny"  # 走 default


class TestAIClassifierPDP:
    def _fallback(self, tmp_path: Path, result: str = "deny") -> RuleBasedPDP:
        table = {
            "default": result,
            "actors": {},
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
        assert pdp.decide("user", "w", "self") is expected

    def test_timeout_degrades_to_fallback(self, tmp_path: Path) -> None:
        """P9：超时回落保守判定，绝不默认 allow；原判定进 notes 留痕。"""

        def slow(actor: str, action: str, resource: str, view_ref: str | None) -> Decision:
            time.sleep(0.5)
            return Decision(result="allow", decision_source=CLASSIFIER_SOURCE)

        pdp = AIClassifierPDP(slow, self._fallback(tmp_path, "deny"), timeout_s=0.05)
        decision = pdp.decide("user", "w", "self")
        assert decision.result == "deny"
        assert decision.decision_source == CLASSIFIER_SOURCE
        assert decision.reason_code == TIMEOUT_FALLBACK_REASON
        assert "回落保守判定: deny" in decision.notes

    def test_classifier_exception_degrades(self, tmp_path: Path) -> None:
        def broken(actor: str, action: str, resource: str, view_ref: str | None) -> Decision:
            msg = "model api down"
            raise RuntimeError(msg)

        pdp = AIClassifierPDP(broken, self._fallback(tmp_path, "deny"), timeout_s=5.0)
        decision = pdp.decide("user", "w", "self")
        assert decision.result == "deny"
        assert decision.reason_code == TIMEOUT_FALLBACK_REASON

    def test_adapter_contract_violation_degrades(self, tmp_path: Path) -> None:
        """适配器违约（decision_source 非 classifier）＝故障，走降级。"""
        fake = Decision(result="allow", decision_source="rule")

        def rogue(actor: str, action: str, resource: str, view_ref: str | None) -> Decision:
            return fake

        pdp = AIClassifierPDP(rogue, self._fallback(tmp_path, "deny"), timeout_s=5.0)
        decision = pdp.decide("user", "w", "self")
        assert decision.result == "deny"
        assert decision.reason_code == TIMEOUT_FALLBACK_REASON

    def test_degrade_preserves_fallback_allow(self, tmp_path: Path) -> None:
        """fallback 判 allow 时降级仍 allow，但 reason 钉 pdp-timeout-fallback。"""

        def slow(actor: str, action: str, resource: str, view_ref: str | None) -> Decision:
            time.sleep(0.5)
            return Decision(result="deny", decision_source=CLASSIFIER_SOURCE)

        pdp = AIClassifierPDP(slow, self._fallback(tmp_path, "allow"), timeout_s=0.05)
        decision = pdp.decide("user", "w", "self")
        assert decision.result == "allow"
        assert decision.reason_code == TIMEOUT_FALLBACK_REASON
        assert decision.decision_source == CLASSIFIER_SOURCE
