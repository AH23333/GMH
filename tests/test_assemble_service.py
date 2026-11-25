"""AssembleService / ViewBuilder 证人（蓝图 §8.2 装配段；P1 决策落盘 / P5 A3）。

全真实组件集成（真 Query+Content+ViewBuilder+EWS+Estimator），覆盖：
- 装配闭环：候选→筛选→渲染入对象→视图落盘→assemble_select 落盘（P1）；
- A3：refs 逐个在 objects/ 存在（persist_view 深校验过）；
- 策略 v0：审计事件不进候选；尾优先塞满即停；渲染单行摘要；
- 确定性：同事件流 + 同预算 + 同配置 → 同 input_hash（A/B 双仓）；
- ViewBuilder：构造即落盘（P5）；引用不存在对象当场抛（A3 fail-closed）。
"""

from pathlib import Path

from harness.bootstrap import bootstrap, init_repo, new_session
from harness.context.assemble_service import ASSEMBLE_POLICY_VERSION, render_event
from harness.context.reference_ledger import NullLedger
from harness.context.view_builder import ViewBuilder
from harness.protocol.event import EventDraft
from harness.protocol.refs import ContentRef
from harness.protocol.view import ViewObject

UUIDS = [f"01936b0a-7c00-7000-8000-00000000000{i}" for i in range(9)]


def make_repo(tmp_path: Path) -> Path:
    return init_repo(tmp_path / "repo")


def write_route_decisions(app, session, intents: list[str]) -> None:
    for i, intent in enumerate(intents):
        app.ews.append_event_checked(
            EventDraft(
                event_type="route_decision",
                writer_id="main",
                uuid_v7=UUIDS[i],
                intent=intent,
                decision="allow",
            ),
            session,
        )


class TestAssembleLoop:
    def test_full_arc_view_and_event_persisted(self, tmp_path: Path) -> None:
        """装配闭环：视图落 views/ + assemble_select 落事件流（P1：先于模型调用）。"""
        repo = make_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        write_route_decisions(app, session, ["q1", "q2", "q3"])
        result = app.assemble.assemble(10_000, session)
        # 视图落盘且可读回（P5：文件名即身份）
        assert app.view_store.get(result.input_hash) == result.view
        assert (repo / "views" / f"{result.input_hash}.json").is_file()
        # assemble_select 事件在流中，payload 带 input_hash（P1 决策落盘）
        events = list(app.event_store.read_shard("main"))
        select = [e for e in events if e.event_type == "assemble_select"]
        assert len(select) == 1
        assert select[0].payload["input_hash"] == result.input_hash
        assert select[0].payload["assemble_policy_version"] == ASSEMBLE_POLICY_VERSION
        # A3：refs 全部在 objects/ 存在（persist_view 已深校验）
        for ref in result.view.refs:
            assert (repo / "objects" / ref.hash).is_file()
        assert len(result.selected_uuids) == 3

    def test_audit_events_excluded_from_candidates(self, tmp_path: Path) -> None:
        """策略 v0：审计事件（pep_denied）不进上下文候选。"""
        repo = make_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        write_route_decisions(app, session, ["q1"])
        app.ews.append_event_audit("pep_denied", {"probe": "noise"}, session)
        result = app.assemble.assemble(10_000, session)
        assert len(result.selected_uuids) == 1
        rendered = (repo / "objects" / result.view.refs[0].hash).read_text(encoding="utf-8")
        assert "pep_denied" not in rendered
        assert "route_decision" in rendered

    def test_render_is_one_line_summary(self, tmp_path: Path) -> None:
        """渲染 v0：单行摘要（payload 不进渲染，防超长行破坏 torn tail 语义）。"""
        repo = make_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        write_route_decisions(app, session, ["q1"])
        result = app.assemble.assemble(10_000, session)
        content = (repo / "objects" / result.view.refs[0].hash).read_text(encoding="utf-8")
        assert content == render_event(
            next(e for e in app.query.ordered_events() if e.event_type == "route_decision")
        )
        assert "\n" not in content

    def test_budget_respected_and_chronological(self, tmp_path: Path) -> None:
        """预算：Σ估算 ≤ budget；引用列表保持全序（旧→新）。"""
        repo = make_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        write_route_decisions(app, session, ["q1", "q2", "q3"])
        result = app.assemble.assemble(10_000, session)
        assert result.estimated_chars <= 10_000
        texts = [
            (repo / "objects" / ref.hash).read_text(encoding="utf-8")
            for ref in result.view.refs
        ]
        assert texts == sorted(texts)  # seq 递增 = 字典序稳定的全序证词

    def test_tail_first_skip_and_stop(self, tmp_path: Path) -> None:
        """尾优先：预算只够最新一条 → 只选最新（skip-and-stop 不回头）。"""
        repo = make_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        write_route_decisions(app, session, ["q1", "q2", "q3"])
        route_events = app.query.events_of_type("route_decision")
        newest = route_events[-1]
        exact = app.token_estimator.estimate_chars(render_event(newest))
        result = app.assemble.assemble(exact, session)
        assert result.selected_uuids == (newest.uuid_v7,)
        content = (repo / "objects" / result.view.refs[0].hash).read_text(encoding="utf-8")
        assert "q3" in content

    def test_zero_budget_empty_view_still_persisted(self, tmp_path: Path) -> None:
        """budget=0：空引用列表是合法视图（模型只见 envelope）；事件照落。"""
        repo = make_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        write_route_decisions(app, session, ["q1"])
        result = app.assemble.assemble(0, session)
        assert result.view.refs == []
        assert result.estimated_chars == 0
        assert app.view_store.get(result.input_hash) == result.view
        select = [
            e for e in app.event_store.read_shard("main")
            if e.event_type == "assemble_select"
        ]
        assert select[0].payload["selected_count"] == 0

    def test_negative_budget_fails_closed(self, tmp_path: Path) -> None:
        repo = make_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        try:
            app.assemble.assemble(-1, session)
        except ValueError:
            pass
        else:
            raise AssertionError("负预算必须 ValueError（fail-closed）")

    def test_determinism_two_repos_same_input_hash(self, tmp_path: Path) -> None:
        """A/B 双仓确定性：同事件形态 + 同预算 + 同配置 → 同 input_hash。"""
        hashes = []
        for sub in ("a", "b"):
            repo = init_repo(tmp_path / f"repo-{sub}")
            app = bootstrap(repo)
            session = new_session(app)
            write_route_decisions(app, session, ["q1", "q2", "q3"])
            result = app.assemble.assemble(10_000, session)
            hashes.append(result.input_hash)
        assert hashes[0] == hashes[1]

    def test_second_assemble_sees_first_select_event(self, tmp_path: Path) -> None:
        """上次装配的决策事件进入下次候选（决策轨迹是上下文的一部分）。"""
        repo = make_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        write_route_decisions(app, session, ["q1"])
        app.assemble.assemble(10_000, session)
        result2 = app.assemble.assemble(10_000, session)
        assert len(result2.selected_uuids) == 2  # route_decision + assemble_select


class TestViewBuilder:
    def test_build_and_persist_p5(self, tmp_path: Path) -> None:
        """P5：构造即经 EWS.persist_view 落盘，返回 input_hash。"""
        repo = make_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        builder = ViewBuilder(app.ews)
        vo, input_hash = builder.build_and_persist(
            refs=[],
            tools_hash="0" * 64,
            model_params={"temperature": 0.1},
            prompt_hash="1" * 64,
            assemble_policy_version="test-policy",
            session=session,
        )
        assert app.view_store.get(input_hash) == vo
        assert vo.assemble_policy_version == "test-policy"

    def test_missing_ref_fails_closed_a3(self, tmp_path: Path) -> None:
        """A3 fail-closed：引用不存在的对象 → persist_view 当场抛。"""
        repo = make_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        builder = ViewBuilder(app.ews)
        ghost = ContentRef(hash="e" * 64, kind="text")
        try:
            builder.build_and_persist(
                refs=[ghost],
                tools_hash="0" * 64,
                model_params={},
                prompt_hash="1" * 64,
                assemble_policy_version="test-policy",
                session=session,
            )
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("引用不存在对象必须 FileNotFoundError（A3）")

    def test_view_object_frozen(self, tmp_path: Path) -> None:
        """ViewObject 不可变（P5：落盘后不改写）。"""
        repo = make_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        result = app.assemble.assemble(10_000, session)
        try:
            result.view.prompt_hash = "x"  # type: ignore[misc]
        except Exception:
            pass
        else:
            raise AssertionError("ViewObject 必须 frozen")
        assert isinstance(result.view, ViewObject)


class TestNullLedger:
    def test_null_semantics(self) -> None:
        """NullLedger 占位不撒谎：record 静默、refcount 恒 0。"""
        ledger = NullLedger()
        ledger.record("a" * 64, "b" * 64)
        assert ledger.refcount("a" * 64) == 0
