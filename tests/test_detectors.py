"""检测器证人（B2）：循环 2008 签名算法【D3】/转圈 liveness/孤儿 2007/注册位。

LoopDetector：窗口 W=8 滑动、阈值 T=3、签名确定性（jcs 规范化）、窗口逐出重置；
LivenessTracker：结果哈希未变才命中；
OrphanDetector：生效∧死/挂起∧无 4011 四象限；
DetectorRegistry：注册名 1:1、重名即拒、run_all 聚合确定性。
"""

import pytest

from harness.governance.detector_registry import (
    DelegationSnapshot,
    DetectorRegistry,
    LivenessTracker,
    LoopDetector,
    OrphanDetector,
    text_signature,
    tool_signature,
)


def test_tool_signature_deterministic_and_order_insensitive() -> None:
    a = tool_signature("edit", {"path": "a.py", "mode": "w"})
    b = tool_signature("edit", {"mode": "w", "path": "a.py"})
    c = tool_signature("edit", {"path": "b.py", "mode": "w"})
    assert a == b  # jcs 规范化：键序无关
    assert a != c


def test_text_signature_truncates_512() -> None:
    long_output = "x" * 4096
    same_prefix = "x" * 512 + "DIFFERENT-TAIL"
    assert text_signature(long_output) == text_signature("x" * 512)
    assert text_signature(long_output) != text_signature(same_prefix.replace("x" * 512, "y" * 512))


class TestLoopDetector:
    def test_threshold_hit_on_third(self) -> None:
        d = LoopDetector()
        assert d.feed("sig") is None
        assert d.feed("sig") is None
        finding = d.feed("sig")
        assert finding is not None and finding.count == 3

    def test_window_eviction_resets_count(self) -> None:
        d = LoopDetector(window=8, threshold=3)
        for _ in range(2):
            assert d.feed("sig") is None
        for i in range(8):  # 8 个异签名把两个旧 sig 逐出窗口
            assert d.feed(f"other-{i}") is None
        assert d.feed("sig") is None  # 窗口内仅 1 个 sig
        assert d.feed("sig") is None  # 第 2 个
        assert d.feed("sig").count == 3  # 第 3 个再触阈值

    def test_interleaved_signatures_independent(self) -> None:
        d = LoopDetector()
        assert d.feed("a") is None
        assert d.feed("b") is None
        assert d.feed("a") is None
        assert d.feed("b") is None
        assert d.feed("a").count == 3  # a 先达阈值（b 仅 2）

    def test_tool_round_helper(self) -> None:
        d = LoopDetector(threshold=2)
        assert d.feed_tool_round("edit", {"p": 1}) is None
        finding = d.feed_tool_round("edit", {"p": 1})
        assert finding.signature == tool_signature("edit", {"p": 1})

    def test_invalid_config_rejected(self) -> None:
        with pytest.raises(ValueError):
            LoopDetector(window=0)
        with pytest.raises(ValueError):
            LoopDetector(threshold=0)


class TestLivenessTracker:
    def test_unchanged_result_hash_hits(self) -> None:
        t = LivenessTracker()
        assert t.observe("w1", "edit", "a.py", "hash-1") is False  # 首见
        assert t.observe("w1", "edit", "a.py", "hash-1") is True  # 转圈

    def test_changed_result_hash_resets(self) -> None:
        t = LivenessTracker()
        t.observe("w1", "edit", "a.py", "hash-1")
        assert t.observe("w1", "edit", "a.py", "hash-1") is True
        assert t.observe("w1", "edit", "a.py", "hash-2") is False  # 状态变化
        assert t.observe("w1", "edit", "a.py", "hash-2") is True  # 新状态的重复

    def test_distinct_triples_independent(self) -> None:
        t = LivenessTracker()
        t.observe("w1", "edit", "a.py", "hash-1")
        assert t.observe("w2", "edit", "a.py", "hash-1") is False  # writer 不同


class TestOrphanDetector:
    def test_orphan_dead_worker(self) -> None:
        snap = DelegationSnapshot(
            delegation_id="d-1", status="active",
            worker_alive=False, worker_suspended=False, has_report=False,
        )
        findings = OrphanDetector().scan([snap])
        assert [f.delegation_id for f in findings] == ["d-1"]

    def test_orphan_suspended_worker(self) -> None:
        snap = DelegationSnapshot(
            delegation_id="d-2", status="active",
            worker_alive=True, worker_suspended=True, has_report=False,
        )
        assert [f.delegation_id for f in OrphanDetector().scan([snap])] == ["d-2"]

    def test_alive_worker_not_orphan(self) -> None:
        snap = DelegationSnapshot(
            delegation_id="d-3", status="active",
            worker_alive=True, worker_suspended=False, has_report=False,
        )
        assert OrphanDetector().scan([snap]) == ()

    def test_report_present_not_orphan(self) -> None:
        snap = DelegationSnapshot(
            delegation_id="d-4", status="active",
            worker_alive=False, worker_suspended=False, has_report=True,
        )
        assert OrphanDetector().scan([snap]) == ()

    def test_non_active_status_not_orphan(self) -> None:
        snap = DelegationSnapshot(
            delegation_id="d-5", status="completed",
            worker_alive=False, worker_suspended=False, has_report=False,
        )
        assert OrphanDetector().scan([snap]) == ()

    def test_scan_empty_input(self) -> None:
        assert OrphanDetector().scan([]) == ()


class TestDetectorRegistry:
    def test_register_and_run_all_aggregates(self) -> None:
        reg = DetectorRegistry()
        snaps = [DelegationSnapshot("d-9", "active", False, False, False)]
        reg.register("orphan", lambda: OrphanDetector().scan(snaps))
        reg.register("loop", lambda: [LoopDetector(threshold=1).feed("s")])
        findings = reg.run_all()
        kinds = sorted(type(f).__name__ for f in findings)
        assert kinds == ["LoopFinding", "OrphanFinding"]  # 注册名序聚合

    def test_duplicate_name_rejected(self) -> None:
        reg = DetectorRegistry()
        reg.register("orphan", lambda: ())
        with pytest.raises(ValueError, match="重名"):
            reg.register("orphan", lambda: ())

    def test_empty_name_rejected(self) -> None:
        reg = DetectorRegistry()
        with pytest.raises(ValueError, match="不得为空"):
            reg.register("", lambda: ())

    def test_names_sorted(self) -> None:
        reg = DetectorRegistry()
        reg.register("z-det", lambda: ())
        reg.register("a-det", lambda: ())
        assert reg.names() == ("a-det", "z-det")

    def test_dm05_dm06_mounting_note(self) -> None:
        """DM-05/06 欠项挂位：注册位在位，循环/孤儿检测器可注册即证。"""
        reg = DetectorRegistry()
        reg.register("loop-2008", lambda: ())
        reg.register("orphan-2007", lambda: ())
        assert set(reg.names()) == {"loop-2008", "orphan-2007"}
