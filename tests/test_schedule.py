"""定时任务计划证人（批次 G-G2）。

真源：批次 G-G2 三裁决——①计划入账=0998 config 收录（AI 经工具创建，工具
内部 config_set；进程-文件归属红线：AI 零直接写权）；②触发式=interval+cron
双粒度；③工具集=create/cancel/list 三件；定时器在外（cron/任务计划调
`harness tick`，harness 不引入 daemon——G1 一次性进程哲学一致）。
"""

import io
import json
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from harness.bootstrap import (
    MAX_SCHEDULE_PLANS,
    _parse_cron_field,
    bootstrap,
    cron_matches,
    cron_next_match_ms,
    init_repo,
    mark_schedule_run,
    new_session,
    plan_due,
    scan_schedule_plans,
    schedule_cancel,
    schedule_create,
    schedule_list,
)
from harness.integration.cli import main
from harness.runtime.session_runtime import SessionRuntime

#: 共享触发式（60 分钟间隔）
_INTERVAL = {"kind": "interval", "interval_minutes": 60}
#: 共享触发式（5 分钟间隔）
_FIVE_MIN = {"kind": "interval", "interval_minutes": 5}
#: 共享触发式（每分钟 cron）
_EVERY_MIN_CRON = {"kind": "cron", "expr": "* * * * *"}


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    init_repo(root)
    return root


@pytest.fixture()
def app(repo: Path):
    application = bootstrap(repo)
    return application


@pytest.fixture()
def session(app) -> object:
    return new_session(app)


class _FakeOutcome:
    judgment_uuid = "fake-judgment"
    tool_rounds = 0
    denials = 0


class TestCronParsing:
    def test_star_range_step(self) -> None:
        assert _parse_cron_field("*", 0, 59) == set(range(60))
        assert _parse_cron_field("*/15", 0, 59) == {0, 15, 30, 45}
        assert _parse_cron_field("1-5", 1, 31) == {1, 2, 3, 4, 5}
        assert _parse_cron_field("1,3,5", 0, 59) == {1, 3, 5}
        assert _parse_cron_field("5/15", 0, 59) == {5, 20, 35, 50}

    def test_out_of_range_rejected(self) -> None:
        with pytest.raises(ValueError, match="越界"):
            _parse_cron_field("60", 0, 59)
        with pytest.raises(ValueError, match="越界"):
            _parse_cron_field("0-24", 0, 23)

    def test_matches_minute_hour(self) -> None:
        assert cron_matches("30 * * * *", datetime(2026, 11, 29, 8, 30))
        assert not cron_matches("30 * * * *", datetime(2026, 11, 29, 8, 31))

    def test_matches_weekday_sunday_zero(self) -> None:
        # 2026-11-29 是周日：cron 周日=0
        assert cron_matches("* * * * 0", datetime(2026, 11, 29, 12, 0))
        assert not cron_matches("* * * * 1", datetime(2026, 11, 29, 12, 0))
        # 2026-11-30 是周一
        assert cron_matches("* * * * 1", datetime(2026, 11, 30, 12, 0))

    def test_dom_dow_or_semantics(self) -> None:
        # 日与周均受限时 POSIX OR：15 号或周一
        assert cron_matches("* * 15 * 1", datetime(2026, 11, 15, 12, 0))  # 15 号（周日）
        assert cron_matches("* * 15 * 1", datetime(2026, 11, 16, 12, 0))  # 周一（16 号）
        assert not cron_matches("* * 15 * 1", datetime(2026, 11, 17, 12, 0))

    def test_field_count_validated(self) -> None:
        with pytest.raises(ValueError, match="五字段"):
            cron_matches("* * * *", datetime(2026, 1, 1))

    def test_next_match_after(self) -> None:
        after = int(datetime(2026, 11, 29, 8, 0, 0).timestamp() * 1000)
        nxt = cron_next_match_ms("30 * * * *", after)
        assert nxt is not None
        assert datetime.fromtimestamp(nxt / 1000) == datetime(2026, 11, 29, 8, 30)

    def test_next_match_none_within_limit(self) -> None:
        # 永不匹配（2 月 30 日）→ 上限内无匹配返回 None
        after = int(datetime(2026, 1, 1, 0, 0, 0).timestamp() * 1000)
        assert cron_next_match_ms("* * 30 2 *", after) is None


class TestScheduleTools:
    def test_create_defaults_to_session_writer(self, app, session) -> None:
        result = schedule_create(app, session, {"name": "p1", "trigger": _INTERVAL})
        assert "created schedule/p1" in result
        plan = scan_schedule_plans(app)["p1"]
        assert plan.writer_id == session.writer_id
        assert plan.cancelled is False
        assert plan.last_run_ms is None

    def test_create_validates_name(self, app, session) -> None:
        with pytest.raises(ValueError, match="name"):
            schedule_create(app, session, {"name": "", "trigger": _INTERVAL})
        with pytest.raises(ValueError, match="name"):
            schedule_create(app, session, {"name": "a/b", "trigger": _INTERVAL})

    def test_create_validates_writer_allowlist(self, app, session) -> None:
        with pytest.raises(ValueError, match="白名单"):
            schedule_create(
                app,
                session,
                {"name": "p2", "writer_id": "intruder", "trigger": _INTERVAL},
            )

    def test_create_validates_trigger(self, app, session) -> None:
        with pytest.raises(ValueError, match="interval_minutes"):
            schedule_create(app, session, {"name": "p3", "trigger": {"kind": "interval"}})
        with pytest.raises(ValueError, match="五字段"):
            bad_cron = {"kind": "cron", "expr": "* * * *"}
            schedule_create(app, session, {"name": "p4", "trigger": bad_cron})
        with pytest.raises(ValueError, match="kind"):
            schedule_create(app, session, {"name": "p5", "trigger": {"kind": "hourly"}})

    def test_cancel_and_idempotent_text(self, app, session) -> None:
        schedule_create(app, session, {"name": "p6", "trigger": _INTERVAL})
        assert "cancelled" in schedule_cancel(app, session, {"name": "p6"})
        assert scan_schedule_plans(app)["p6"].cancelled is True
        assert "已是取消态" in schedule_cancel(app, session, {"name": "p6"})

    def test_cancel_unknown_rejected(self, app, session) -> None:
        with pytest.raises(ValueError, match="不存在"):
            schedule_cancel(app, session, {"name": "absent"})

    def test_list_reports_plans(self, app, session) -> None:
        assert "无定时任务计划" in schedule_list(app, session, {})
        schedule_create(app, session, {"name": "p7", "trigger": _INTERVAL})
        listing = schedule_list(app, session, {})
        assert "schedule/p7" in listing
        assert "生效中" in listing

    def test_scan_skips_corrupt_records(self, app, session) -> None:
        # 坏 0006（name 非字符串）跳过；好 0006 保留
        app.ews.append_event_audit("0006", {"name": 123, "trigger": _INTERVAL}, session)
        schedule_create(app, session, {"name": "good", "trigger": _INTERVAL})
        # 前序缺失的 0007/0008（无对应 0006）跳过
        app.ews.append_event_audit("0007", {"name": "ghost"}, session)
        app.ews.append_event_audit("0008", {"name": "ghost", "last_run_ms": 1}, session)
        plans = scan_schedule_plans(app)
        assert set(plans) == {"good"}


class TestScheduleLedger:
    """升号 R-7 后的三词位落账断言（0006/0007/0008；0998 信号面回净）。"""

    def _events(self, app, code: str) -> list[dict]:
        return [
            event.payload if isinstance(event.payload, dict) else {}
            for event in app.query.events_of_type(code)
        ]

    def test_create_writes_0006(self, app, session) -> None:
        schedule_create(app, session, {"name": "p", "trigger": _INTERVAL, "note": "n"})
        events = self._events(app, "0006")
        assert len(events) == 1
        assert events[0]["name"] == "p"
        assert events[0]["trigger"] == _INTERVAL
        assert events[0]["writer_id"] == session.writer_id
        assert events[0]["note"] == "n"

    def test_cancel_writes_0007_idempotent_no_reappend(self, app, session) -> None:
        schedule_create(app, session, {"name": "p", "trigger": _INTERVAL})
        schedule_cancel(app, session, {"name": "p"})
        assert len(self._events(app, "0007")) == 1
        schedule_cancel(app, session, {"name": "p"})  # 幂等不重复落
        assert len(self._events(app, "0007")) == 1

    def test_mark_run_writes_0008(self, app, session) -> None:
        schedule_create(app, session, {"name": "p", "trigger": _INTERVAL})
        plan = scan_schedule_plans(app)["p"]
        mark_schedule_run(app, session, plan, 1_234)
        events = self._events(app, "0008")
        assert len(events) == 1
        assert events[0]["last_run_ms"] == 1_234
        assert scan_schedule_plans(app)["p"].last_run_ms == 1_234

    def test_ledger_off_0998(self, app, session) -> None:
        """计划生命周期全走三词位，0998 流零 schedule 记录（升号告警信号面回净）。"""
        schedule_create(app, session, {"name": "p", "trigger": _INTERVAL})
        plan = scan_schedule_plans(app)["p"]
        mark_schedule_run(app, session, plan, 1)
        schedule_cancel(app, session, {"name": "p"})
        for event in app.query.events_of_type("0998"):
            payload = event.payload if isinstance(event.payload, dict) else {}
            assert "schedule" not in str(payload.get("key", ""))

    def test_merge_order_cancel_keeps_last_run(self, app, session) -> None:
        """归并序：0006→0008→0007 之后态=已取消且 last_run 保留。"""
        schedule_create(app, session, {"name": "p", "trigger": _INTERVAL})
        plan = scan_schedule_plans(app)["p"]
        mark_schedule_run(app, session, plan, 7_777)
        schedule_cancel(app, session, {"name": "p"})
        merged = scan_schedule_plans(app)["p"]
        assert merged.cancelled is True
        assert merged.last_run_ms == 7_777

    def test_plan_count_cap(self, app, session) -> None:
        for i in range(MAX_SCHEDULE_PLANS):
            schedule_create(app, session, {"name": f"p{i}", "trigger": _INTERVAL})
        with pytest.raises(ValueError, match="上限"):
            schedule_create(app, session, {"name": "over", "trigger": _INTERVAL})
        # 取消一个即可再创建（活跃数回退）
        schedule_cancel(app, session, {"name": "p0"})
        schedule_create(app, session, {"name": "over", "trigger": _INTERVAL})


class TestPlanDue:
    def _plan(self, trigger: dict, last_run_ms: int | None):
        from harness.bootstrap import SchedulePlan

        return SchedulePlan(
            name="t",
            writer_id="main",
            trigger=trigger,
            budget=None,
            model=None,
            cancelled=False,
            last_run_ms=last_run_ms,
            note=None,
        )

    def test_interval_first_run_due(self) -> None:
        assert plan_due(self._plan(_INTERVAL, None), 1_000_000) is True

    def test_interval_not_yet_due(self) -> None:
        assert plan_due(self._plan(_INTERVAL, 500_000), 1_000_000) is False

    def test_interval_overdue(self) -> None:
        assert plan_due(self._plan(_FIVE_MIN, 0), 10 * 60_000) is True

    def test_cron_past_match_due(self) -> None:
        # 每分钟表达式：last_run 一分钟前 → 到期
        now = int(time.time() * 1000)
        assert plan_due(self._plan(_EVERY_MIN_CRON, now - 120_000), now) is True

    def test_cron_future_match_not_due(self) -> None:
        # 锚定分钟中段：now 落分钟头 10 秒时 last_run 落上分钟尾，本分钟匹配已到会翻转判定
        now = int(time.time() * 1000)
        now = now - (now % 60_000) + 30_000
        assert plan_due(self._plan(_EVERY_MIN_CRON, now - 10_000), now) is False

    def test_unknown_trigger_not_due(self) -> None:
        assert plan_due(self._plan({}, None), 1_000_000) is False


class _FakeRuntime:
    def __init__(self) -> None:
        self.loop = SimpleNamespace(
            run_turn=lambda budget, session, message=None: _FakeOutcome()
        )

    def __enter__(self) -> "_FakeRuntime":
        return self

    def __exit__(self, *exc: object) -> bool:
        return False


@pytest.fixture()
def fake_factory(monkeypatch: pytest.MonkeyPatch) -> dict:
    captured: dict = {}

    def _factory(app_object, **kwargs: object) -> _FakeRuntime:
        captured["kwargs"] = kwargs
        return _FakeRuntime()

    monkeypatch.setattr("harness.integration.cli.make_agent_runtime", _factory)
    return captured


class TestTick:
    def test_tick_no_plans_noop(self, repo: Path, capsys: pytest.CaptureFixture) -> None:
        assert main(["tick", str(repo)]) == 0
        assert "无到期计划" in capsys.readouterr().out

    def test_tick_interval_plan_end_to_end(
        self, repo: Path, app, session, capsys: pytest.CaptureFixture, fake_factory: dict
    ) -> None:
        schedule_create(app, session, {"name": "daily", "trigger": _INTERVAL})
        capsys.readouterr()
        assert main(["tick", str(repo), "--api-key", "k"]) == 0
        out = capsys.readouterr().out
        assert "计划 daily 到期" in out
        assert "已拉起" in out
        # 工具三件已注入拉起的 run 会话
        tools = set(fake_factory["kwargs"]["tools"])
        assert tools == {"schedule_create", "schedule_cancel", "schedule_list"}
        # last_run 已记（0998 流上最新态）
        plan = scan_schedule_plans(app)["daily"]
        assert plan.last_run_ms is not None
        # 二次 tick：间隔未到 → 不再拉起
        capsys.readouterr()
        assert main(["tick", str(repo)]) == 0
        assert "无到期计划" in capsys.readouterr().out

    def test_tick_cron_plan(
        self, repo: Path, app, session, capsys: pytest.CaptureFixture, fake_factory: dict
    ) -> None:
        schedule_create(app, session, {"name": "every-minute", "trigger": _EVERY_MIN_CRON})
        capsys.readouterr()
        assert main(["tick", str(repo), "--api-key", "k"]) == 0
        assert "已拉起" in capsys.readouterr().out
        # 分钟内二次 tick 不重复触发
        capsys.readouterr()
        assert main(["tick", str(repo), "--api-key", "k"]) == 0
        assert "无到期计划" in capsys.readouterr().out

    def test_tick_cancelled_plan_skipped(
        self, repo: Path, app, session, capsys: pytest.CaptureFixture
    ) -> None:
        schedule_create(app, session, {"name": "gone", "trigger": _INTERVAL})
        schedule_cancel(app, session, {"name": "gone"})
        capsys.readouterr()
        assert main(["tick", str(repo)]) == 0
        assert "无到期计划" in capsys.readouterr().out

    def test_tick_lock_busy_fail_soft(
        self, repo: Path, app, session, capsys: pytest.CaptureFixture, fake_factory: dict
    ) -> None:
        schedule_create(app, session, {"name": "busy", "trigger": _INTERVAL})
        lock = SessionRuntime(repo).acquire(session.writer_id)
        try:
            capsys.readouterr()
            assert main(["tick", str(repo)]) == 0
            captured = capsys.readouterr()
            assert "拉起失败" in captured.err
            # 失败计划 last_run 不记：下次 tick 仍会尝试
            assert scan_schedule_plans(app)["busy"].last_run_ms is None
        finally:
            lock.release()


class TestRunSchedulingGuard:
    """run 定时拉起守卫：D1 锁互斥（外部定时器并发重叠→exit 2）+--writer+takeover 4020。"""

    def test_run_lock_busy_exit2(
        self, repo: Path, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(repo)
        monkeypatch.setattr(sys, "stdin", io.StringIO())
        lock = SessionRuntime(repo).acquire("main")
        try:
            code = main(["run", ".", "--api-key", "k"])
            captured = capsys.readouterr()
            assert code == 2
            assert "活句柄" in captured.err
        finally:
            lock.release()

    def test_run_writer_lock_busy_exit2(
        self, repo: Path, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(repo)
        monkeypatch.setattr(sys, "stdin", io.StringIO())
        lock = SessionRuntime(repo).acquire("worker-w1")
        try:
            code = main(["run", ".", "--api-key", "k", "--writer", "worker-w1"])
            captured = capsys.readouterr()
            assert code == 2
            assert "活句柄" in captured.err
        finally:
            lock.release()

    def test_run_success_releases_lock(
        self,
        repo: Path,
        capsys: pytest.CaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
        fake_factory: dict,
    ) -> None:
        monkeypatch.chdir(repo)
        monkeypatch.setattr(sys, "stdin", io.StringIO())
        assert main(["run", ".", "--api-key", "k"]) == 0
        assert "TurnOutcome" in capsys.readouterr().out
        assert not (repo / "locks" / "main.lock").exists()

    def test_run_takeover_writes_4020(
        self,
        repo: Path,
        capsys: pytest.CaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
        fake_factory: dict,
    ) -> None:
        with subprocess.Popen([sys.executable, "-c", "pass"]) as dead:
            dead_pid = dead.pid
            dead.wait(timeout=30)
        lock_dir = repo / "locks"
        lock_dir.mkdir(parents=True, exist_ok=True)
        (lock_dir / "main.lock").write_text(
            json.dumps({"pid": dead_pid, "started_ms": 1, "heartbeat_ms": 1}),
            encoding="utf-8",
        )
        monkeypatch.chdir(repo)
        monkeypatch.setattr(sys, "stdin", io.StringIO())
        assert main(["run", ".", "--api-key", "k"]) == 0
        capsys.readouterr()
        shard = repo / "events" / "orchestrator.jsonl"
        events = [json.loads(line) for line in shard.read_text(encoding="utf-8").splitlines()]
        restarted = [event for event in events if event["event_type"] == "4020"]
        assert restarted
        assert restarted[0]["payload"]["writer_id"] == "main"
