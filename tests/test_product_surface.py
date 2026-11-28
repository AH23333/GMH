"""L7 产品面四件证人（批次 F4）。

射程：
- ReceiptRenderer：Receipt/CommitReceipt 纯文本渲染（行结构钉死，阶段 0 零新增依赖）；
- ApprovalPrompt：y/N 确认；fail-closed 空输入/未识别输入一律否决；
- MetricsRecorder：JSONL 行落盘+读回（无文件=空清单，不抛——空也是事实）；
- AuditBrowser：writer#seq 全序键列 + 四维过滤（writer/type/reason/source）+ limit。
"""

from pathlib import Path

import pytest

from harness.product.approval_prompt import ApprovalPrompt
from harness.product.audit_browser import AuditBrowser, AuditRow
from harness.product.metrics_recorder import ROW_FILENAME, MetricsRecorder
from harness.product.receipt_renderer import ReceiptRenderer
from harness.protocol.decision import Decision
from harness.protocol.event import Event
from harness.protocol.hlc import HLC
from harness.protocol.receipt import Receipt
from harness.versioning.commit_service import CommitReceipt


def _event(
    seq: int,
    *,
    writer_id: str = "main",
    event_type: str = "0001",
    reason_code: str | None = None,
    decision_source: str | None = None,
) -> Event:
    """直构事件（pydantic 即可，无需 EWS 重装配）。"""
    decision = (
        Decision(result="deny", reason_code=reason_code, decision_source="rule")
        if reason_code
        else None
    )
    return Event(
        event_type=event_type,
        hlc=HLC(wall_ms=1_700_000_000_000 + seq, logical=0),
        seq=seq,
        writer_id=writer_id,
        uuid_v7=f"u-{seq:04d}",
        intent="test",
        prev_hash="0" * 64,
        decision=decision,
        decision_source=decision_source,
    )


class _StubQuery:
    """AuditBrowser 测试底座：ordered_events 返回直构事件元组。"""

    def __init__(self, events: tuple[Event, ...]) -> None:
        self._events = events

    def ordered_events(self, *, verify_chain: bool = True) -> tuple[Event, ...]:
        return self._events


class TestReceiptRenderer:
    def test_plain_receipt_lines(self) -> None:
        receipt = Receipt(
            affected_event_ids=["u-1", "u-2"],
            decisions=[],
            unit_open=False,
            cumulative_counts={"events": 2},
            next_commit_hint="hint-x",
        )
        assert ReceiptRenderer.render_receipt(receipt).splitlines() == [
            "affected: 2 事件",
            "  event u-1",
            "  event u-2",
            "next_commit_hint: hint-x",
        ]

    def test_decision_lines_rendered(self) -> None:
        receipt = Receipt(
            affected_event_ids=["u-1"],
            decisions=[
                Decision(
                    result="deny", reason_code="budget-exhausted", decision_source="rule"
                )
            ],
            unit_open=False,
            cumulative_counts={},
            next_commit_hint="",
        )
        out = ReceiptRenderer.render_receipt(receipt)
        assert "decision: deny reason=budget-exhausted" in out.splitlines()

    def test_commit_receipt_three_lines(self) -> None:
        receipt = CommitReceipt(
            commit_hash="a" * 40,
            event_seq=3,
            event_uuid="u-3",
            event_count=3,
            total_events=10,
        )
        assert ReceiptRenderer.render_commit_receipt(receipt).splitlines() == [
            "commit: aaaaaaaaaaaa",
            "锚点: Event-Seq=3 Event-Uuid=u-3",
            "覆盖: 3 条（全序共 10）",
        ]


class TestApprovalPrompt:
    @pytest.mark.parametrize("answer", ["y", "Y", "yes", "YES", "  y  "])
    def test_yes_variants_approve(self, answer: str) -> None:
        prompt = ApprovalPrompt(input_fn=lambda question: answer)
        assert prompt.confirm("u-1") is True

    @pytest.mark.parametrize("answer", ["", "n", "N", "no", "maybe", "1"])
    def test_fail_closed_everything_else_denies(self, answer: str) -> None:
        prompt = ApprovalPrompt(input_fn=lambda question: answer)
        assert prompt.confirm("u-1") is False


class TestMetricsRecorder:
    def test_rows_roundtrip(self, tmp_path: Path) -> None:
        recorder = MetricsRecorder(tmp_path / "observations")
        recorder.record("latency_p50", 120)
        recorder.record("latency_p99", 480, unit="ms")
        rows = recorder.rows()
        assert len(rows) == 2
        assert rows[0]["metric"] == "latency_p50"
        assert rows[0]["value"] == 120
        assert rows[1]["unit"] == "ms"
        assert (tmp_path / "observations" / ROW_FILENAME).exists()

    def test_explicit_ts_and_unit(self, tmp_path: Path) -> None:
        recorder = MetricsRecorder(tmp_path / "observations")
        recorder.record("tokens", 99, unit="tok", ts_ms=1_700_000_000_000)
        assert recorder.rows()[0]["ts"] == 1_700_000_000_000

    def test_empty_dir_reads_empty(self, tmp_path: Path) -> None:
        assert MetricsRecorder(tmp_path / "observations").rows() == []

    def test_empty_metric_name_rejected(self, tmp_path: Path) -> None:
        recorder = MetricsRecorder(tmp_path / "observations")
        with pytest.raises(ValueError, match="metric 名不得为空"):
            recorder.record("", 1)


class TestAuditBrowser:
    def _browser(self, *events: Event) -> AuditBrowser:
        return AuditBrowser(_StubQuery(events))

    def test_key_is_writer_seq(self) -> None:
        rows = self._browser(_event(1)).rows()
        assert rows == [
            AuditRow(
                key="main#1",
                event_type="0001",
                uuid_v7="u-0001",
                intent="test",
                reason_code=None,
                decision_source=None,
            )
        ]

    def test_filters_writer_type_reason_source(self) -> None:
        e_main = _event(1, writer_id="main")
        e_audit = _event(
            2,
            writer_id="_audit",
            event_type="3001",
            reason_code="no-such-domain",
            decision_source="rule",
        )
        browser = self._browser(e_main, e_audit)
        assert [r.key for r in browser.rows(writer_id="_audit")] == ["_audit#2"]
        assert [r.key for r in browser.rows(event_type="3001")] == ["_audit#2"]
        assert [r.key for r in browser.rows(reason_code="no-such-domain")] == ["_audit#2"]
        assert [r.key for r in browser.rows(decision_source="rule")] == ["_audit#2"]
        assert [r.key for r in browser.rows(writer_id="main")] == ["main#1"]

    def test_limit_truncates(self) -> None:
        browser = self._browser(*(_event(i) for i in range(1, 5)))
        assert [r.key for r in browser.rows(limit=2)] == ["main#1", "main#2"]

    def test_no_match_returns_empty(self) -> None:
        assert self._browser(_event(1)).rows(event_type="3001") == []
