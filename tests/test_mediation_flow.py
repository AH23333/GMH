"""批次⑤b2 证人：中介判断流（0003 输出文本→真值表四值映射协议）。

真源锚点：
- 评审 §4 L324「证据结论→真值表（报分歧→派调查→证实阻断/证伪解除）」
  +L327「证据类全走 0003+2001/2002 线，真值表消费在中介账上」；
- 评审 §3.1 2001/2002/2004 词位（真值表行快照入 payload）；
- 二次 §1.5 L156 truth_table_row 契约；L140 其余 payload 自然字段随实现
  细化（4011 claims 内 claims_issue/evidence_verdict 自标）；
- 四次矩阵 warning_engine 行 ⑤b2 锚（0003 输出文本→真值表四值映射协议）。

拍板（2026-11-29，用户）：范围=全套四值+run 链接线；映射协议=结构化
判定块（尾行 JSON，与 v0 工具指令文本协议同构）；解析失败=suspect=1
保守落账；触发判据=装配选中集含未处理 4011。
"""

from pathlib import Path

import pytest
import uuid_utils

from harness.bootstrap import bootstrap, init_repo, new_session
from harness.governance.warning_engine import (
    collect_truth_values,
    pending_report_uuid,
)
from harness.protocol.event import EventDraft
from harness.runtime.agent_loop import AgentLoop, parse_suspect_block
from harness.runtime.tool_dispatcher import ToolDispatcher
from harness.session import SessionContext


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    return init_repo(tmp_path / "repo")


def _seed_report(
    app: object,
    session: SessionContext,
    *,
    line: str = "delegate",
    claims: dict | None = None,
) -> tuple[str, str]:
    """播种 4010（委托/调查）+4011（终态汇报）一对，返回 (did, report_uuid)。"""
    call_id = str(uuid_utils.uuid7())
    handoff = EventDraft(
        event_type="4010",
        writer_id="main",
        uuid_v7=str(uuid_utils.uuid7()),
        intent="handoff -> worker-1",
        call_id=call_id,
        payload={
            "worker": "worker-1",
            "taskbook_ref": "tb-1",
            "trigger_call_id": call_id,
            "line": line,
        },
    )
    did = app.ews.append_event_checked(handoff, session).affected_event_ids[0]
    report_content = app.content_store.put("汇报正文".encode(), "text")
    report = EventDraft(
        event_type="4011",
        writer_id="main",
        uuid_v7=str(uuid_utils.uuid7()),
        intent=f"4011 {did}",
        payload={"delegation_id": did, "claims": claims or {}},
        input_hash="a" * 64,
        model="stub",
        prompt_version="p1",
        output_hash=report_content.hash,
        output_kind="text",
    )
    report_uuid = app.ews.append_event_checked(report, session).affected_event_ids[0]
    return did, report_uuid


class _StubModelPort:
    """固定输出文本的模型端口（判定块由用例给足）。"""

    def __init__(self, app: object, text: str) -> None:
        self._app = app
        self._ref = app.content_store.put(text.encode(), "text")

    def invoke(self, input_hash: str, session: SessionContext) -> EventDraft:
        return EventDraft(
            event_type="0003",
            writer_id=session.writer_id,
            uuid_v7=str(uuid_utils.uuid7()),
            intent="respond",
            output_kind="text",
            input_hash=input_hash,
            model="stub",
            prompt_version="p1",
            output_hash=self._ref.hash,
        )


def _make_loop(app: object, stub: _StubModelPort) -> AgentLoop:
    return AgentLoop(
        assemble=app.assemble,
        model_port=stub,
        dispatcher=ToolDispatcher(app.ews, {}),
        ews=app.ews,
        query=app.query,
        content_store=app.content_store,
    )


class TestParseSuspectBlock:
    """判定块协议：尾行单键 JSON {"suspect": 0|1}；解析不出返回 None。"""

    def test_valid_zero_and_one(self) -> None:
        assert parse_suspect_block('{"suspect": 0}') == 0
        assert parse_suspect_block('{"suspect": 1}') == 1

    def test_block_after_judgment_text(self) -> None:
        text = "经查该汇报属实，存疑。\n{'suspect': 1}".replace("'", '"')
        assert parse_suspect_block(text) == 1

    def test_missing_block_returns_none(self) -> None:
        assert parse_suspect_block("该汇报看起来没有问题") is None

    def test_block_not_last_line_returns_none(self) -> None:
        text = '{"suspect": 1}\n后续说明行'
        assert parse_suspect_block(text) is None

    def test_invalid_values_return_none(self) -> None:
        assert parse_suspect_block('{"suspect": 2}') is None
        assert parse_suspect_block('{"suspect": true}') is None  # bool 非 0|1
        assert parse_suspect_block('{"suspect": "1"}') is None
        assert parse_suspect_block("{}") is None


class TestCollectTruthValues:
    """四值收集：claims 读 4011 自标、dispatched 派生 4010 线别、verdict 仅调查线。"""

    def test_claims_read_and_default(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        _seed_report(app, session, claims={"claims_issue": 1})
        report = app.query.events_of_type("4011")[0]
        claims, _, _ = collect_truth_values(app.query, report, 1)
        assert claims == 1

    def test_claims_missing_means_unclaimed(self, repo: Path) -> None:
        """claims_issue 缺省=0（言语行为缺失即未声称，不替报告者补写）。"""
        app = bootstrap(repo)
        session = new_session(app)
        _seed_report(app, session, claims={})
        report = app.query.events_of_type("4011")[0]
        claims, _, _ = collect_truth_values(app.query, report, 1)
        assert claims == 0

    def test_claims_invalid_fails_closed(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        _seed_report(app, session, claims={"claims_issue": 2})
        report = app.query.events_of_type("4011")[0]
        with pytest.raises(ValueError, match="claims_issue 非法值"):
            collect_truth_values(app.query, report, 1)

    def test_dispatched_by_line(self, repo: Path) -> None:
        """dispatched=4010 线别派生（"派"=查询不是记录）。"""
        app = bootstrap(repo)
        session = new_session(app)
        _seed_report(app, session, line="investigate")
        _seed_report(app, session, line="delegate")
        reports = app.query.events_of_type("4011")
        _, dispatched_inv, _ = collect_truth_values(app.query, reports[0], 1)
        _, dispatched_del, _ = collect_truth_values(app.query, reports[1], 1)
        assert dispatched_inv == 1
        assert dispatched_del == 0

    def test_verdict_investigate_line_read(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        _seed_report(
            app, session, line="investigate", claims={"evidence_verdict": 1}
        )
        report = app.query.events_of_type("4011")[0]
        _, dispatched, verdict = collect_truth_values(app.query, report, 1)
        assert dispatched == 1
        assert verdict == 1

    def test_verdict_missing_is_unanswered(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        _seed_report(app, session, line="investigate", claims={})
        report = app.query.events_of_type("4011")[0]
        _, _, verdict = collect_truth_values(app.query, report, 1)
        assert verdict is None

    def test_verdict_invalid_fails_closed(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        _seed_report(
            app, session, line="investigate", claims={"evidence_verdict": "未证实"}
        )
        report = app.query.events_of_type("4011")[0]
        with pytest.raises(ValueError, match="evidence_verdict 非法值"):
            collect_truth_values(app.query, report, 1)

    def test_verdict_delegate_line_always_none(self, repo: Path) -> None:
        """委派线汇报不读 evidence_verdict（verdict 语义=调查自标）。"""
        app = bootstrap(repo)
        session = new_session(app)
        _seed_report(
            app, session, line="delegate", claims={"evidence_verdict": 1}
        )
        report = app.query.events_of_type("4011")[0]
        _, dispatched, verdict = collect_truth_values(app.query, report, 1)
        assert dispatched == 0
        assert verdict is None


class TestPendingReportUuid:
    """触发判据：选中集含未处理 4011 → 最新未处理者；每报必落一条守卫。"""

    def test_no_report_returns_none(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        seed = EventDraft(
            event_type="0001",
            writer_id="main",
            uuid_v7=str(uuid_utils.uuid7()),
            intent="q1",
        )
        uuid = app.ews.append_event_checked(seed, session).affected_event_ids[0]
        assert pending_report_uuid(app.query, (uuid,)) is None

    def test_newest_unprocessed_selected(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        _, _first = _seed_report(app, session)
        _, second = _seed_report(app, session)
        selected = tuple(
            event.uuid_v7 for event in app.query.events_excluding_types(("3001",))
        )
        assert pending_report_uuid(app.query, selected) == second  # 最新优先

    def test_processed_report_skipped(self, repo: Path) -> None:
        """已处理（0003 payload.report_id 指向）跳过——每报恰一条 suspect。"""
        app = bootstrap(repo)
        session = new_session(app)
        _, first = _seed_report(app, session)
        processed = EventDraft(
            event_type="0003",
            writer_id="main",
            uuid_v7=str(uuid_utils.uuid7()),
            intent="respond",
            output_kind="text",
            input_hash="b" * 64,
            model="stub",
            prompt_version="p1",
            output_hash="c" * 64,
            payload={"report_id": first, "suspect": 1},
        )
        app.ews.append_event_checked(processed, session)
        selected = tuple(
            event.uuid_v7 for event in app.query.events_excluding_types(("3001",))
        )
        assert pending_report_uuid(app.query, selected) is None


class TestMediationFlowIntegration:
    """真图端到端：判断回合判定块→0003 suspect 落账→emit 真值表结果事件。"""

    def test_block_consensus_lands_2004(self, repo: Path) -> None:
        """claims=1∧suspect=1 → 阻断 2004（行快照+证据引用）。"""
        app = bootstrap(repo)
        session = new_session(app)
        _, report_uuid = _seed_report(
            app, session, claims={"claims_issue": 1}
        )
        stub = _StubModelPort(app, "经查汇报属实，与我的判断一致。\n" + '{"suspect": 1}')
        outcome = _make_loop(app, stub).run_turn(10_000, session)
        judgment = app.query.events_of_type("0003")[-1]
        assert judgment.uuid_v7 == outcome.judgment_uuid
        assert judgment.payload["suspect"] == 1  # 每报必落
        assert judgment.payload["report_id"] == report_uuid
        blocks = app.query.events_of_type("2004")
        assert len(blocks) == 1
        row = blocks[0].payload["truth_table_row"]
        assert row["kind"] == "block"
        assert (row["claims"], row["suspect"], row["dispatched"], row["verdict"]) == (
            1,
            1,
            0,
            None,
        )
        assert row["evidence_refs"] == [report_uuid, judgment.uuid_v7]

    def test_parse_failure_conservative_suspect(self, repo: Path) -> None:
        """无判定块 → suspect=1 保守落账 → 2001 未证实（解析不出不得放行）。"""
        app = bootstrap(repo)
        session = new_session(app)
        _seed_report(app, session, claims={"claims_issue": 0})
        stub = _StubModelPort(app, "该汇报看起来没有问题")
        _make_loop(app, stub).run_turn(10_000, session)
        judgment = app.query.events_of_type("0003")[-1]
        assert judgment.payload["suspect"] == 1
        warnings = app.query.events_of_type("2001")
        assert len(warnings) == 1
        row = warnings[0].payload["truth_table_row"]
        assert (row["claims"], row["suspect"]) == (0, 1)
        assert row["kind"] == "unverified"

    def test_exactly_once_second_turn_plain(self, repo: Path) -> None:
        """第二回合（已处理）→ 0003 无 suspect/report_id、无新 2xxx。"""
        app = bootstrap(repo)
        session = new_session(app)
        _seed_report(app, session, claims={"claims_issue": 1})
        stub = _StubModelPort(app, "判断完毕。\n" + '{"suspect": 1}')
        loop = _make_loop(app, stub)
        loop.run_turn(10_000, session)
        assert len(app.query.events_of_type("2004")) == 1
        loop.run_turn(10_000, session)  # 第二回合：报告已处理
        seconds = list(app.query.events_of_type("0003"))
        assert len(seconds) == 2
        assert not (seconds[-1].payload or {}).get("suspect")  # 非判断回合不带 suspect
        assert len(app.query.events_of_type("2004")) == 1  # 每报恰一条

    def test_non_judgment_turn_untouched(self, repo: Path) -> None:
        """无 4011 的普通回合：0003 不带 suspect/report_id、零 2xxx。"""
        app = bootstrap(repo)
        session = new_session(app)
        stub = _StubModelPort(app, "普通回应文本")
        _make_loop(app, stub).run_turn(10_000, session)
        judgment = app.query.events_of_type("0003")[-1]
        assert not (judgment.payload or {}).get("suspect")
        assert not (judgment.payload or {}).get("report_id")
        assert app.query.events_of_type("2001") == ()
        assert app.query.events_of_type("2004") == ()

    def test_investigation_verdict_block(self, repo: Path) -> None:
        """调查线汇报 verdict=1 → 阻断 2004（dispatched=1 派生+verdict 读数）。"""
        app = bootstrap(repo)
        session = new_session(app)
        _seed_report(
            app,
            session,
            line="investigate",
            claims={"claims_issue": 0, "evidence_verdict": 1},
        )
        stub = _StubModelPort(app, "调查已回，证据属实。\n" + '{"suspect": 1}')
        _make_loop(app, stub).run_turn(10_000, session)
        blocks = app.query.events_of_type("2004")
        assert len(blocks) == 1
        row = blocks[0].payload["truth_table_row"]
        assert (row["claims"], row["suspect"], row["dispatched"], row["verdict"]) == (
            0,
            1,
            1,
            1,
        )

    def test_investigation_unanswered_pending_no_event(self, repo: Path) -> None:
        """调查未回（verdict=None）→ PENDING 不落结果事件；0003 suspect 照落。"""
        app = bootstrap(repo)
        session = new_session(app)
        _seed_report(app, session, line="investigate", claims={"claims_issue": 0})
        stub = _StubModelPort(app, "调查还在进行。\n" + '{"suspect": 1}')
        _make_loop(app, stub).run_turn(10_000, session)
        judgment = app.query.events_of_type("0003")[-1]
        assert judgment.payload["suspect"] == 1
        assert app.query.events_of_type("2001") == ()
        assert app.query.events_of_type("2002") == ()
        assert app.query.events_of_type("2004") == ()
