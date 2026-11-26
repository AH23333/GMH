"""L2 commit 切片证人（证人先行：git_port / commit_service / CLI commit 落盘前编写）。

射程（架构 §7.4 + 蓝图 P14 / R5）：
- CliGitPort：subprocess git 真 commit 往返（trailer 写入 / 读出解析；无 HEAD → None）；
- init_repo git 化：`harness init` 负责两次 init + `.gitattributes` 守则
  （`*.jsonl text eol=lf`，严禁 merge=union）；
- CommitService：语义边界 commit——trailer 锚点 `(seq, uuid_v7)` 不从 commit hash
  派生（squash 不破坏可寻址性）；`Event-Count` 增量计数（P14：本 commit 覆盖
  N 条，基线 = 上次锚点 uuid 在全序中的位次，零额外状态）；`Reversible`
  确定性聚合（R5：覆盖范围内出现工具/委派事件即 no——阶段 0 无 ToolRegistry，
  unknown 按 no fail-closed；零模型参与）；
- fail-closed 拒绝臂：空流 / 重放 findings 非空（id_conflict / chain_break /
  torn_tail）/ 无新事件（上次锚点 uuid 即尾事件）→ CommitRejectedError，
  CLI 层落 3006 `commit_rejected` 审计（payload.reason 非空）。
"""

import json
from pathlib import Path

import pytest
import uuid_utils

from harness.bootstrap import bootstrap, init_repo, new_session
from harness.protocol.canonical import loads_strict
from harness.protocol.decision import AUDIT_WRITER_ID
from harness.protocol.event import EventDraft
from harness.substrate.git_port import CliGitPort, GitPort
from harness.versioning.commit_service import (
    CommitReceipt,
    CommitRejectedError,
    CommitService,
)


def _uuid() -> str:
    return str(uuid_utils.uuid7())


def _init(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    init_repo(repo)
    return repo


def _append(repo: Path, event_type: str = "unit_opened") -> None:
    app = bootstrap(repo)
    session = new_session(app)
    draft = EventDraft(
        event_type=event_type,
        writer_id=session.writer_id,
        uuid_v7=_uuid(),
        intent="test",
        decision="allow",
    )
    app.ews.append(draft, session)


def _append_tool_call(repo: Path) -> None:
    """落一条生成型 tool_call（覆盖范围内含工具事件 → Reversible=no）。

    v5.4 钉子：tool_call 的 call_id = 本事件 uuid_v7（不引入新 ID 发生器）。
    """
    app = bootstrap(repo)
    session = new_session(app)
    event_uuid = _uuid()
    draft = EventDraft(
        event_type="tool_call",
        writer_id=session.writer_id,
        uuid_v7=event_uuid,
        intent="invoke-tool",
        decision="allow",
        output_kind="tool_call",
        call_id=event_uuid,
        model="test-model",
        prompt_version="test-v0",
        input_hash="a" * 64,
        output_hash="b" * 64,
    )
    app.ews.append(draft, session)


def _svc(repo: Path) -> tuple[CommitService, CliGitPort]:
    app = bootstrap(repo)
    port = CliGitPort(repo)
    return CommitService(port, app.replay), port


class TestInitGitAttributes:
    def test_init_writes_gitattributes(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        attrs = repo / ".gitattributes"
        assert attrs.exists()
        text = attrs.read_text(encoding="utf-8")
        assert "*.jsonl text eol=lf" in text
        # 守则：规则行（非注释）严禁 merge=union
        rule_lines = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
        assert all("merge=union" not in ln for ln in rule_lines)

    def test_init_creates_git_repo_idempotent(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        assert CliGitPort(repo).is_git_repo()
        init_repo(repo)  # 幂等：二次 init 不炸、守则文件不变
        assert "*.jsonl text eol=lf" in (repo / ".gitattributes").read_text(encoding="utf-8")


class TestCliGitPort:
    def test_trailers_roundtrip(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        port = CliGitPort(repo)
        assert port.last_trailers() is None
        (repo / "events" / "main.jsonl").write_text("{}\n", encoding="utf-8")
        port.stage_all()
        commit_hash = port.commit("语义边界", {"Event-Seq": "3", "Reversible": "no"})
        assert len(commit_hash) == 40
        assert port.last_trailers() == {"Event-Seq": "3", "Reversible": "no"}

    def test_not_a_git_repo_fail_closed(self, tmp_path: Path) -> None:
        bare = tmp_path / "bare"
        bare.mkdir()
        port = CliGitPort(bare)
        assert not port.is_git_repo()
        with pytest.raises(RuntimeError, match="不是 git 仓库"):
            port.commit("x", {})


class TestCommitService:
    def test_first_commit_anchors_tail_event(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        _append(repo)
        svc, port = _svc(repo)
        receipt = svc.commit("语义边界")
        assert isinstance(receipt, CommitReceipt)
        assert receipt.event_seq == 0
        assert receipt.event_count == 1
        assert receipt.total_events == 1
        app = bootstrap(repo)
        session = new_session(app)
        tail = list(app.event_store.read_shard(session.writer_id))[-1]
        assert receipt.event_uuid == tail.uuid_v7
        trailers = port.last_trailers()
        assert trailers is not None
        assert trailers["Event-Seq"] == "0"
        assert trailers["Event-Uuid"] == tail.uuid_v7
        assert trailers["Event-Count"] == "1"
        assert trailers["Reversible"] == "yes"

    def test_commit_without_new_events_rejected(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        _append(repo)
        svc, _ = _svc(repo)
        svc.commit("第一次")
        with pytest.raises(CommitRejectedError):
            svc.commit("重复")

    def test_incremental_commit_counts_new_events_only(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        _append(repo)
        svc, port = _svc(repo)
        svc.commit("第一次")
        _append(repo, "unit_closed")
        receipt = svc.commit("第二次")
        assert receipt.event_seq == 1
        assert receipt.event_count == 1
        assert receipt.total_events == 2
        trailers = port.last_trailers()
        assert trailers is not None
        assert trailers["Event-Count"] == "1"
        assert trailers["Event-Seq"] == "1"

    def test_empty_stream_rejected(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        svc, _ = _svc(repo)
        with pytest.raises(CommitRejectedError):
            svc.commit("空流")

    def test_dirty_stream_rejected_fail_closed(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        _append(repo)
        # 伪造跨分片 id_conflict：复制 main 行改 intent 写入 other 分片（同 uuid 异内容）
        lines = (repo / "events" / "main.jsonl").read_text(encoding="utf-8").splitlines()
        raw = loads_strict(lines[0])
        assert isinstance(raw, dict)
        raw["intent"] = "tampered"
        (repo / "events" / "other.jsonl").write_text(
            json.dumps(raw, ensure_ascii=False, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        svc, _ = _svc(repo)
        with pytest.raises(CommitRejectedError, match="id_conflict"):
            svc.commit("脏流")

    def test_reversible_no_when_tool_events_covered(self, tmp_path: Path) -> None:
        repo = _init(tmp_path)
        _append(repo)
        _append_tool_call(repo)
        svc, port = _svc(repo)
        receipt = svc.commit("带工具事件")
        assert receipt.event_count == 2
        trailers = port.last_trailers()
        assert trailers is not None
        assert trailers["Reversible"] == "no"

    def test_commit_and_record_returns_receipt_and_none(
        self, tmp_path: Path
    ) -> None:
        """bootstrap.commit_and_record：成功 → CommitReceipt；拒绝 → None + 3006 落盘。"""
        from harness.bootstrap import commit_and_record

        repo = _init(tmp_path)
        _append(repo)
        app = bootstrap(repo)
        session = new_session(app)
        receipt = commit_and_record(app, session, "第一次")
        assert isinstance(receipt, CommitReceipt)
        assert commit_and_record(app, session, "无新事件") is None
        events = list(app.event_store.read_shard(AUDIT_WRITER_ID))
        assert [e.event_type for e in events][-1] == "commit_rejected"

    def test_protocol_shape(self) -> None:
        """GitPort / CommitService 结构化协议（isinstance 不用于运行时判定）。"""
        assert isinstance(GitPort, type)
        assert callable(CommitService)
        assert issubclass(CommitRejectedError, Exception)


class TestCliCommit:
    def test_commit_success_renders_receipt(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from harness.integration.cli import main

        repo = _init(tmp_path)
        _append(repo)
        code = main(["commit", str(repo), "-m", "语义边界"])
        assert code == 0
        out = capsys.readouterr().out
        assert "Event-Seq" in out or "seq" in out

    def test_rejected_records_3006_audit(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from harness.integration.cli import main

        repo = _init(tmp_path)
        assert main(["commit", str(repo), "-m", "空流"]) == 1
        app = bootstrap(repo)
        session = new_session(app)
        events = list(app.event_store.read_shard(AUDIT_WRITER_ID))
        assert [e.event_type for e in events] == ["commit_rejected"]
        assert events[0].payload is not None
        assert isinstance(events[0].payload.get("reason"), str)
        assert events[0].payload["reason"]
        assert list(app.event_store.read_shard(session.writer_id)) == []

    def test_success_then_reject_leaves_audit_tail(
        self, tmp_path: Path
    ) -> None:
        from harness.integration.cli import main

        repo = _init(tmp_path)
        _append(repo)
        assert main(["commit", str(repo), "-m", "第一次"]) == 0
        assert main(["commit", str(repo), "-m", "无新事件"]) == 1
        app = bootstrap(repo)
        session = new_session(app)
        events = list(app.event_store.read_shard(AUDIT_WRITER_ID))
        assert [e.event_type for e in events][-1] == "commit_rejected"
        # 会话分片保持干净（LF-02：审计不落被治理者分片）
        assert list(app.event_store.read_shard(session.writer_id))
