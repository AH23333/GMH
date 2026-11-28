"""L6 接入层 CLI 证人（蓝图 v0.12 迁移点 + v0.18 L6 切片 A）。

证人先于实现：本文件在 integration/cli.py 落盘前编写。

射程：
- append 子命令：CLI 可落白名单生命周期/用户覆盖事件（checked 路径）；
  审计 / call_id 配对 / 生成型 / 未登记类型一律 fail-closed（退出码 2 零落盘）；
- assemble 子命令：手动装配，输出 input_hash / selected / estimated；
- main.py 薄转发看护：harness.main.main is harness.integration.cli.main。
"""

import json
from pathlib import Path

import pytest

from harness.protocol.decision import SYSTEM_WRITER_ID
from harness.bootstrap import bootstrap, init_repo, new_session
from harness.integration.cli import main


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
        assert "append" in out
        assert "assemble" in out

    def test_version_exits_zero(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit) as exc:
            main(["--version"])
        assert exc.value.code == 0
        assert capsys.readouterr().out.strip()


class TestAppend:
    def test_lifecycle_roundtrip(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        repo = _init(tmp_path)
        code = main(
            [
                "append",
                "unit_opened",
                str(repo),
                "--payload",
                json.dumps({"budget_tokens": 4096}),
            ]
        )
        assert code == 0
        out = capsys.readouterr().out
        assert "unit_opened" in out
        # 读回：checked 路径落盘，payload 原样
        app = bootstrap(repo)
        session = new_session(app)
        events = list(app.event_store.read_shard(session.writer_id))
        assert [e.event_type for e in events] == ["unit_opened"]
        assert events[0].payload == {"budget_tokens": 4096}
        assert events[0].intent == "cli-append"

    def test_user_override_appendable(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        assert main(["append", "user_override", str(repo)]) == 0
        app = bootstrap(repo)
        session = new_session(app)
        events = list(app.event_store.read_shard(SYSTEM_WRITER_ID))
        assert [e.event_type for e in events] == ["user_override"]  # A7：2005=编排●→orchestrator

    def test_custom_intent(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        assert main(["append", "unit_closed", str(repo), "--intent", "wrap-up"]) == 0
        app = bootstrap(repo)
        session = new_session(app)
        events = list(app.event_store.read_shard(session.writer_id))
        assert events[0].intent == "wrap-up"

    def test_audit_type_rejected_fail_closed(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        code = main(["append", "pep_denied", str(repo)])
        assert code == 2
        app = bootstrap(repo)
        session = new_session(app)
        assert not list(app.event_store.read_shard(session.writer_id))

    def test_call_id_paired_type_rejected(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        assert main(["append", "tool_call", str(repo)]) == 2
        assert main(["append", "tool_result", str(repo)]) == 2
        assert main(["append", "handoff", str(repo)]) == 2
        app = bootstrap(repo)
        session = new_session(app)
        assert not list(app.event_store.read_shard(session.writer_id))

    def test_generated_type_rejected(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        assert main(["append", "generated_output", str(repo)]) == 2
        app = bootstrap(repo)
        session = new_session(app)
        assert not list(app.event_store.read_shard(session.writer_id))

    def test_unregistered_type_rejected(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        assert main(["append", "no_such_event", str(repo)]) == 2

    def test_system_event_types_rejected(self, tmp_path: Path) -> None:
        """系统路径事件（assemble_select 是 P1 载体）CLI 不得手落。"""
        repo = _init(tmp_path)
        assert main(["append", "assemble_select", str(repo)]) == 2

    def test_bad_payload_json_rejected(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        assert main(["append", "unit_opened", str(repo), "--payload", "{not-json"]) == 2
        app = bootstrap(repo)
        session = new_session(app)
        assert not list(app.event_store.read_shard(session.writer_id))

    def test_requires_initialized_repo(self, tmp_path: Path) -> None:
        assert main(["append", "unit_opened", str(tmp_path / "nope")]) == 2


class TestAssemble:
    def test_reports_projection(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        repo = _init(tmp_path)
        main(["append", "unit_opened", str(repo)])
        main(["append", "user_override", str(repo)])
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
        main(["append", "unit_opened", str(repo)])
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
            if e.event_type == "assemble_select"
        ]
        assert len(selects) == 2

    def test_budget_flag_accepted(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        repo = _init(tmp_path)
        assert main(["append", "unit_opened", str(repo)]) == 0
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
