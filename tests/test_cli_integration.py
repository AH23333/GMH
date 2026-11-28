"""L6 接入层 CLI 证人（蓝图 v0.12 迁移点 + v0.18 L6 切片 A + 批次 F4 D5 命令面）。

射程：
- append 墓碑：D5 裁定 CLI 直落白名单整体移除（四词迁中介会话 checked 路径、
  2005 走 override 命令）——保留显式错误面（退出码 2 零落盘）；
- D5 命令面 E2E：override/inject/anchor/config 语义入口 + 治理六词命令
  （grant/revoke/promote/demote/freeze/unfreeze）+ approve/deny 审批出口
  ——分片路由（orchestrator/main/_audit）逐词验证；
- 只读观测面：signals/trace/audit（provenance 下钻、四维过滤、limit）；
- assemble 子命令：手动装配，输出 input_hash / selected / estimated；
- main.py 薄转发看护：harness.main.main is harness.integration.cli.main。
"""

from pathlib import Path

import pytest

from harness.bootstrap import bootstrap, init_repo, new_session
from harness.integration.cli import main
from harness.protocol.decision import AUDIT_WRITER_ID, SYSTEM_WRITER_ID


def _init(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    init_repo(repo)
    return repo


class TestHelpAndVersion:
    def test_help_exits_zero(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit) as exc:
            main(["--help"])
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "append" in out  # 墓碑保留（显式 D5 错误面）
        assert "assemble" in out
        assert "override" in out
        assert "signals" in out

    def test_version_exits_zero(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit) as exc:
            main(["--version"])
        assert exc.value.code == 0
        assert capsys.readouterr().out.strip()


class TestAppendTombstone:
    """D5 裁定：CLI 直落白名单整体移除——append 保留为显式墓碑（退出码 2）。"""

    def test_unit_batch_words_removed(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        repo = _init(tmp_path)
        for word in ("4003", "4004", "4005", "4006"):
            capsys.readouterr()
            assert main(["append", word, str(repo)]) == 2
            assert "D5" in capsys.readouterr().err

    def test_user_override_redirects_to_override_command(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        assert main(["append", "2005", str(repo)]) == 2
        assert main(["override", "decision-1", str(repo)]) == 0

    def test_tombstone_zero_side_effects(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        assert main(["append", "4003", str(repo)]) == 2
        app = bootstrap(repo)
        session = new_session(app)
        assert not list(app.event_store.read_shard(session.writer_id))
        assert not list(app.event_store.read_shard(SYSTEM_WRITER_ID))
        assert not list(app.event_store.read_shard(AUDIT_WRITER_ID))


class TestD5CommandSurface:
    """D5 命令面 E2E：语义入口 → 正确分片；fail-closed 路径退出码 2。"""

    def test_override_command(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        assert main(["override", "decision-1", str(repo)]) == 0
        app = bootstrap(repo)
        session = new_session(app)
        events = list(app.event_store.read_shard(SYSTEM_WRITER_ID))
        assert [e.event_type for e in events] == ["2005"]
        assert events[0].payload["decision_ref"] == "decision-1"
        # 覆盖不改写既有判定：只追加（会话分片不动）
        assert not list(app.event_store.read_shard(session.writer_id))

    def test_inject_command_main_shard(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        assert main(["inject", "worker-1", "do the thing", str(repo)]) == 0
        app = bootstrap(repo)
        session = new_session(app)
        events = list(app.event_store.read_shard(session.writer_id))
        assert [e.event_type for e in events] == ["4018"]
        assert events[0].payload["target"] == "worker-1"
        assert events[0].payload["instruction"] == "do the thing"

    def test_anchor_command(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        assert main(["anchor", "milestone-1", str(repo)]) == 0
        app = bootstrap(repo)
        events = list(app.event_store.read_shard(SYSTEM_WRITER_ID))
        assert [e.event_type for e in events] == ["4019"]
        assert events[0].payload["note"] == "milestone-1"

    def test_config_command_and_trace(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        repo = _init(tmp_path)
        assert main(["config", "threshold", "0.8", str(repo)]) == 0
        assert main(["config", "threshold", "0.9", str(repo)]) == 0
        capsys.readouterr()
        assert main(["trace", "misc-captured-count", str(repo)]) == 0
        out = capsys.readouterr().out
        assert "2 条事件依据" in out
        assert "orchestrator#" in out

    def test_governance_commands_land_audit_shard(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        assert (
            main(["grant", "worker-1", str(repo), "--scope", "file:src/", "--ref", "appr-1"])
            == 0
        )
        assert main(["promote", "worker-1", str(repo), "--ref", "appr-1"]) == 0
        assert main(["demote", "worker-1", str(repo), "--ref", "appr-1"]) == 0
        assert (
            main(["revoke", "worker-1", str(repo), "--evidence", '{"4011": "done"}']) == 0
        )
        assert (
            main(
                [
                    "freeze",
                    "worker-1",
                    str(repo),
                    "--reason",
                    "r",
                    "--snapshot",
                    '{"write": false}',
                ]
            )
            == 0
        )
        assert main(["unfreeze", "worker-1", str(repo), "--ref", "appr-2"]) == 0
        app = bootstrap(repo)
        events = list(app.event_store.read_shard(AUDIT_WRITER_ID))
        assert [e.event_type for e in events] == [
            "3011",
            "3007",
            "3008",
            "3012",
            "3009",
            "3010",
        ]

    def test_unfreeze_without_freeze_exits_two(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        assert main(["unfreeze", "worker-1", str(repo), "--ref", "appr-1"]) == 2

    def test_approve_and_deny_commands(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        first = app.ews.append_event_audit("3002", {"rule_id": "r1"}, session)
        second = app.ews.append_event_audit("3002", {"rule_id": "r2"}, session)
        assert main(["approve", first.affected_event_ids[0], str(repo)]) == 0
        assert main(["deny", second.affected_event_ids[0], str(repo)]) == 0
        # 3001-3003 → actor 分片；3013 → _audit 分片（A7 路由）
        assert [e.event_type for e in app.event_store.read_shard(session.writer_id)] == [
            "3002",
            "3002",
            "3003",
        ]
        assert [e.event_type for e in app.event_store.read_shard(AUDIT_WRITER_ID)] == [
            "3013"
        ]

    def test_deny_alias_of_approve_reject(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        receipt = app.ews.append_event_audit("3002", {"rule_id": "r1"}, session)
        required_uuid = receipt.affected_event_ids[0]
        assert main(["approve", required_uuid, str(repo), "--reject"]) == 0
        assert [e.event_type for e in app.event_store.read_shard(AUDIT_WRITER_ID)] == [
            "3013"
        ]

    def test_commands_fail_closed_without_repo(self, tmp_path: Path) -> None:
        missing = str(tmp_path / "nope")
        assert main(["override", "r-1", missing]) == 2
        assert main(["signals", missing]) == 2


class TestObservationSurface:
    """只读观测面：signals（L0-L5 投影）/ trace（provenance 下钻）/ audit（键列过滤）。"""

    def test_signals_command_lists_layers(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        repo = _init(tmp_path)
        assert main(["override", "r-1", str(repo)]) == 0
        capsys.readouterr()
        assert main(["signals", str(repo)]) == 0
        out = capsys.readouterr().out
        assert "[L0] vocab-count" in out
        assert "[L2] total-events" in out
        assert "provenance=sig:L0:vocab-count" in out

    def test_trace_unknown_signal_exits_two(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        assert main(["trace", "no-such-signal", str(repo)]) == 2

    def test_audit_command_filters_and_limit(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        repo = _init(tmp_path)
        assert main(["override", "r-1", str(repo)]) == 0
        assert main(["anchor", "m-1", str(repo)]) == 0
        capsys.readouterr()
        assert main(["audit", str(repo), "--type", "2005"]) == 0
        out = capsys.readouterr().out
        assert "orchestrator#0 2005" in out
        capsys.readouterr()
        assert main(["audit", str(repo), "--limit", "1"]) == 0
        out = capsys.readouterr().out
        assert len([line for line in out.splitlines() if "#" in line]) == 1
        capsys.readouterr()
        assert main(["audit", str(repo), "--type", "0000"]) == 0
        assert "（无匹配事件）" in capsys.readouterr().out


class TestAssemble:
    def test_reports_projection(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        repo = _init(tmp_path)
        main(["override", "r-1", str(repo)])
        code = main(["assemble", str(repo)])
        assert code == 0
        out = capsys.readouterr().out
        assert "input_hash" in out
        assert "selected" in out
        assert "estimated" in out

    def test_each_cli_assemble_records_its_own_decision(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """每次 CLI 装配落自己的 assemble_select（P1），input_hash 随事件流前进而不同。"""
        repo = _init(tmp_path)
        main(["anchor", "m-1", str(repo)])
        hashes: list[str] = []
        for _ in range(2):
            capsys.readouterr()
            assert main(["assemble", str(repo), "--budget", "5000"]) == 0
            out = capsys.readouterr().out
            hashes.append(next(line for line in out.splitlines() if "input_hash" in line))
        assert hashes[0] != hashes[1]
        app = bootstrap(repo)
        session = new_session(app)
        selects = [
            e
            for e in app.event_store.read_shard(session.writer_id)
            if e.event_type == "0002"
        ]
        assert len(selects) == 2

    def test_budget_flag_accepted(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        repo = _init(tmp_path)
        assert main(["anchor", "m-1", str(repo)]) == 0
        assert main(["assemble", str(repo), "--budget", "1"]) == 0
        out = capsys.readouterr().out
        assert "input_hash" in out


class TestRun:
    def test_requires_credentials_fail_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        repo = _init(tmp_path)
        monkeypatch.delenv("BAILU_API_KEY", raising=False)
        assert main(["run", str(repo)]) == 2
        app = bootstrap(repo)
        session = new_session(app)
        assert not list(app.event_store.read_shard(session.writer_id))

    def test_credentials_conflict_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """argparse 互斥组：--credentials 与 --api-key 同给 → SystemExit(2)。"""
        repo = _init(tmp_path)
        cred = tmp_path / "creds.json"
        cred.write_text("{}", encoding="utf-8")
        monkeypatch.delenv("BAILU_API_KEY", raising=False)
        with pytest.raises(SystemExit) as exc:
            main(["run", str(repo), "--credentials", str(cred), "--api-key", "sk-x"])
        assert exc.value.code == 2

    def test_env_key_conflicts_with_credentials_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        repo = _init(tmp_path)
        cred = tmp_path / "creds.json"
        cred.write_text("{}", encoding="utf-8")
        monkeypatch.setenv("BAILU_API_KEY", "sk-env")
        assert main(["run", str(repo), "--credentials", str(cred)]) == 2

    def test_missing_credentials_file_rejected(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        assert main(["run", str(repo), "--credentials", str(tmp_path / "nope.json")]) == 2


class TestMainForwardsToCli:
    def test_main_module_reexports_cli_main(self) -> None:
        from harness import main as main_module

        assert main_module.main is main
