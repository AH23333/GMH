"""批次⑥ 证人：恢复路径（悬空调用补合成 + 中段损坏链重建）。

真源锚点：
- 一次 L291「恢复路径顺带补合成 synthetic=true 重放闭合」+L340 不变量 5 后半；
- 二次 §2.4 步 4（悬空 call 扫描→补合成 4009，synthetic=true, reason=
  recovery）/步 5（中段损坏→对账尺检出→fail-stop→快照+重放重建、与
  对象库交叉验证）；§9.5 T5 步 2；§10 故障表两行；§2.3 快照恢复校验
  （过期 4002 丢弃纯重放）；
- 拍板（2026-11-29，用户）：①各 writer 自愈（H3 不可跨 writer 代补）
  ②重放折叠配对态扫描 ③rebuild 表外人工触发 ④Snapshot 入对账射程。
"""

import json
from pathlib import Path

import pytest
import uuid_utils

from harness.bootstrap import (
    _SYNTHETIC_RESULT_TEXT,
    bootstrap,
    init_repo,
    new_session,
    rebuild_chain,
    synthesize_dangling_results,
)
from harness.integration.cli import main
from harness.protocol.canonical import jcs_sha256_hex, loads_strict
from harness.protocol.event import EventDraft
from harness.protocol.refs import ContentRef
from harness.session import SessionContext
from harness.substrate.snapshot_store import FsSnapshotStore, Snapshot


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    return init_repo(tmp_path / "repo")


def _seed_tool_call(
    app: object, session: SessionContext, *, tool_name: str = "shell"
) -> str:
    """播种 4008（agent_loop L283-299 同形态）；返回 call uuid。"""
    instruction_ref = app.content_store.put(f"指令:{tool_name}".encode(), "text")
    call_uuid = str(uuid_utils.uuid7())
    app.ews.append_event_checked(
        EventDraft(
            event_type="4008",
            writer_id=session.writer_id,
            uuid_v7=call_uuid,
            intent="tool:" + tool_name,
            output_kind="tool_call",
            call_id=call_uuid,
            payload={"tool_name": tool_name, "arguments": {}},
            input_hash="a" * 64,
            model="stub",
            prompt_version="p1",
            output_hash=instruction_ref.hash,
        ),
        session,
    )
    return call_uuid


def _seed_tool_result(
    app: object, session: SessionContext, call_id: str, *, tool_name: str = "shell"
) -> None:
    ref = app.content_store.put(b"ok", "text")
    app.ews.append_event_checked(
        EventDraft(
            event_type="4009",
            writer_id=session.writer_id,
            uuid_v7=str(uuid_utils.uuid7()),
            intent="tool:" + tool_name,
            output_kind="tool_result",
            call_id=call_id,
            payload={"tool_name": tool_name, "is_error": False},
            output_hash=ref.hash,
        ),
        session,
    )


def _seed_plain(app: object, session: SessionContext, note: str) -> None:
    """普通确定型事件（4007 形态，recover_torn_tails 先例）。"""
    app.ews.append_event_checked(
        EventDraft(
            event_type="4007",
            writer_id=session.writer_id,
            uuid_v7=str(uuid_utils.uuid7()),
            intent="seed:" + note,
            payload={"note": note},
        ),
        session,
    )


def _shard_path(repo: Path, writer: str = "main") -> Path:
    return repo / "events" / f"{writer}.jsonl"


def _tamper_seq_jump(repo: Path, index: int, *, writer: str = "main") -> None:
    """完整行中段损坏：改第 index 行 seq（跳号）——链校验在该行断裂。"""
    shard = _shard_path(repo, writer)
    lines = shard.read_text(encoding="utf-8").splitlines()
    raw = json.loads(lines[index])
    raw["seq"] = 99
    lines[index] = json.dumps(raw, ensure_ascii=False)
    shard.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def _tamper_garble(repo: Path, index: int, *, writer: str = "main") -> None:
    """完整行中段损坏：第 index 行替换为非 JSON 文本（loads_strict 抛）。"""
    shard = _shard_path(repo, writer)
    lines = shard.read_text(encoding="utf-8").splitlines()
    lines[index] = "not-json{"
    shard.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def _recovery_4007s(app: object) -> list:
    return [
        event
        for event in app.query.events_of_type("4007")
        if event.intent in ("dangling-result-recovery", "chain-break-rebuild")
    ]


class TestDanglingResultSynthesis:
    """悬空调用补合成（二次 §2.4 步 4；各 writer 自愈拍板①a）。"""

    def test_synthesizes_4009_with_contract(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        call_uuid = _seed_tool_call(app, session)
        assert synthesize_dangling_results(app, session) == 1
        results = app.query.events_of_type("4009")
        assert len(results) == 1
        result = results[0]
        assert result.call_id == call_uuid  # 回指悬空 4008，配对闭合
        assert result.output_kind == "tool_result"
        assert result.payload == {
            "tool_name": "shell",
            "is_error": True,
            "synthetic": True,
            "reason": "recovery",
        }
        text = app.content_store.get(
            ContentRef(hash=result.output_hash, kind="text")
        )
        assert text == _SYNTHETIC_RESULT_TEXT.encode("utf-8")
        recovered = _recovery_4007s(app)
        assert len(recovered) == 1
        assert recovered[0].intent == "dangling-result-recovery"
        assert recovered[0].payload == {
            "writer_id": "main",
            "synthesized_results": 1,
        }

    def test_paired_call_not_resynthesized(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        call_uuid = _seed_tool_call(app, session)
        _seed_tool_result(app, session, call_uuid)
        assert synthesize_dangling_results(app, session) == 0
        assert len(app.query.events_of_type("4009")) == 1  # 原配对不动
        assert _recovery_4007s(app) == []

    def test_empty_repo_zero_writes(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        assert synthesize_dangling_results(app, session) == 0
        assert app.query.events_of_type("4007") == ()

    def test_mixed_scan_heals_only_dangling_in_seq_order(
        self, repo: Path
    ) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        paired = _seed_tool_call(app, session)
        _seed_tool_result(app, session, paired)
        first = _seed_tool_call(app, session, tool_name="read_file")
        second = _seed_tool_call(app, session, tool_name="write_file")
        assert synthesize_dangling_results(app, session) == 2
        synthetic = app.query.events_of_type("4009")[1:]  # 首个为真实配对
        assert [event.call_id for event in synthetic] == [first, second]
        assert [event.payload["tool_name"] for event in synthetic] == [
            "read_file",
            "write_file",
        ]
        recovered = _recovery_4007s(app)
        assert len(recovered) == 1
        assert recovered[0].payload["synthesized_results"] == 2

    def test_idempotent_rerun(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        _seed_tool_call(app, session)
        assert synthesize_dangling_results(app, session) == 1
        assert synthesize_dangling_results(app, session) == 0
        assert len(app.query.events_of_type("4009")) == 1
        assert len(_recovery_4007s(app)) == 1  # 4007 不重复落

    def test_other_writer_dangling_not_healed(self, repo: Path) -> None:
        """H3 写者绑定（拍板①b 排除跨 writer 代补）：worker 会话不代补 main。"""
        app = bootstrap(repo)
        session = new_session(app)
        _seed_tool_call(app, session)  # main 分片悬空
        other = bootstrap(repo, writer_id="worker-w1")
        other_session = new_session(other)
        assert synthesize_dangling_results(other, other_session) == 0
        app2 = bootstrap(repo)
        assert app2.query.events_of_type("4009") == ()
        assert synthesize_dangling_results(app2, new_session(app2)) == 1  # 自愈归位


class TestChainRebuild:
    """中段损坏链重建（丙-2；二次 §2.4 步 5 / §10；表外人工触发）。"""

    def test_green_chain_rejected_zero_mutation(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        for i in range(3):
            _seed_plain(app, session, f"n{i}")
        before = _shard_path(repo).read_bytes()
        with pytest.raises(ValueError, match="链全绿"):
            rebuild_chain(app, new_session(app), "main")
        assert _shard_path(repo).read_bytes() == before
        assert _recovery_4007s(app) == []

    def test_seq_jump_truncated_to_verifiable_prefix(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        for i in range(3):
            _seed_plain(app, session, f"n{i}")
        total = _shard_path(repo).read_bytes()
        first_line = total.split(b"\n")[0] + b"\n"
        _tamper_seq_jump(repo, 1)
        tampered = _shard_path(repo).read_bytes()
        app2 = bootstrap(repo)
        receipt = rebuild_chain(app2, new_session(app2), "main")
        assert receipt.first_bad_line == 1
        assert receipt.surviving_events == 1  # 仅 seq=0 行幸存
        assert receipt.discarded_bytes == len(tampered) - len(first_line)
        after = _shard_path(repo).read_bytes()
        assert after.startswith(total.split(b"\n")[0] + b"\n")
        # 4007 载荷标注链断裂 + 弃置字节
        recovered = _recovery_4007s(app2)
        assert len(recovered) == 1
        assert recovered[0].intent == "chain-break-rebuild"
        assert recovered[0].payload == {
            "writer_id": "main",
            "first_bad_line": 1,
            "discarded_bytes": receipt.discarded_bytes,
        }
        # 截断后链全绿：再重建拒绝
        with pytest.raises(ValueError, match="链全绿"):
            rebuild_chain(app2, new_session(app2), "main")

    def test_garbled_line_located_and_rebuilt(self, repo: Path) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        for i in range(3):
            _seed_plain(app, session, f"n{i}")
        _tamper_garble(repo, 1)
        app2 = bootstrap(repo)
        receipt = rebuild_chain(app2, new_session(app2), "main")
        assert receipt.first_bad_line == 1
        assert receipt.surviving_events == 1
        assert app2.replay.replay().chain_breaks == ()

    def test_missing_object_crosscheck_fails(self, repo: Path) -> None:
        """对象库交叉验证：幸存事件 output_hash 引用缺对象 → fail-closed。"""
        app = bootstrap(repo)
        session = new_session(app)
        _seed_tool_call(app, session)  # 带 output_hash 的幸存者
        _seed_plain(app, session, "after")
        _tamper_seq_jump(repo, 1)  # 末行断裂：4008 幸存
        for path in (repo / "objects").iterdir():
            path.unlink()  # 对象库清空
        app2 = bootstrap(repo)
        with pytest.raises(ValueError, match="交叉验证失败"):
            rebuild_chain(app2, new_session(app2), "main")
        # 4007 已先落（审计留痕），截断不回滚
        assert len(_recovery_4007s(app2)) == 1

    def test_stale_snapshot_rejected_after_rebuild(self, repo: Path) -> None:
        """过期快照由 §2.3 恢复校验自动丢弃（4002 纯重放语义，零额外工作）。"""
        app = bootstrap(repo)
        session = new_session(app)
        for i in range(3):
            _seed_plain(app, session, f"n{i}")
        lines = _shard_path(repo).read_text(encoding="utf-8").splitlines()
        snapshots = FsSnapshotStore(repo)
        snapshots.save(
            Snapshot(
                writer_id="main",
                seq=2,
                chain_hash=jcs_sha256_hex(loads_strict(lines[2])),
                state="{}",
                created_at_ms=1,
            )
        )
        assert snapshots.load_latest("main", app.event_store) is not None
        _tamper_seq_jump(repo, 1)
        app2 = bootstrap(repo)
        rebuild_chain(app2, new_session(app2), "main")
        assert snapshots.load_latest("main", app2.event_store) is None

    def test_unknown_writer_rejected(self, repo: Path) -> None:
        app = bootstrap(repo)
        with pytest.raises(ValueError, match="分片不存在"):
            rebuild_chain(app, new_session(app), "nobody")


class TestCliWiring:
    """CLI 接线：replay 同点位挂补合成；rebuild 表外子命令。"""

    def test_replay_command_synthesizes(self, repo: Path, capsys) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        _seed_tool_call(app, session)
        assert main(["replay", str(repo)]) == 0
        assert "悬空调用补合成" in capsys.readouterr().out
        app2 = bootstrap(repo)
        assert len(app2.query.events_of_type("4009")) == 1
        assert len(_recovery_4007s(app2)) == 1

    def test_replay_command_no_dangling_silent(self, repo: Path, capsys) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        _seed_plain(app, session, "n0")
        assert main(["replay", str(repo)]) == 0
        assert "悬空调用补合成" not in capsys.readouterr().out

    def test_rebuild_command(self, repo: Path, capsys) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        for i in range(3):
            _seed_plain(app, session, f"n{i}")
        _tamper_seq_jump(repo, 1)
        assert main(["rebuild", "main", str(repo)]) == 0
        assert "链断裂重建" in capsys.readouterr().out

    def test_rebuild_green_chain_exit_2(self, repo: Path, capsys) -> None:
        app = bootstrap(repo)
        session = new_session(app)
        _seed_plain(app, session, "n0")
        assert main(["rebuild", "main", str(repo)]) == 2
        assert "链全绿" in capsys.readouterr().err
