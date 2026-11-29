"""批次⑤a 证人：P24 滑轨闸挂起消费面（3002 快照 + resume 闭环）。

真源锚点：
- 三次图 11-1 T1 回合「中断等待 3003/3013」——挂起的批准后出口（恢复
  语义锚）；架构 8.3 批准引用一次性消费（grant_lookup 复用判无效）；
- grant_approval docstring（bootstrap）：「调用方重建原 EventDraft
  （同 uuid，3002 载荷已记 event_uuid_v7）带 ApprovalRef 走 checked
  重提交」——resume 命令即该"调用方"的 CLI 化（批次⑤a 拍板）；
- 批次④闸语义证人（tests/test_slider_gate.py）已覆盖挂起产出；本文件
  只证消费面：快照完整性→配对 3003/3013 校验→同 uuid 重放→一次性消费。

CLI 全链：worker-request --slider gatekeeper 挂 2001（3002 含
suspended_draft 快照）→ approve（3003）→ resume（快照重建带 ref 重放
checked）→ 4003/2001 落账；未批准/已否决/无快照/非 3002/重复消费 →
exit 2（fail-closed）。
"""

import json
from pathlib import Path

import pytest

from harness.bootstrap import (
    bootstrap,
    init_repo,
    new_session,
    resume_suspended,
    suspended_draft_writer,
)
from harness.integration.cli import main


def _cli_draft(writer_id: str, event_type: str = "4003") -> str:
    return json.dumps(
        {
            "event_type": event_type,
            "writer_id": writer_id,
            "intent": "worker 写请求",
            "payload": {"unit_id": "u-1"},
        },
        ensure_ascii=False,
    )


def _read_events(root: Path, writer_id: str) -> list[dict]:
    shard = root / "events" / f"{writer_id}.jsonl"
    if not shard.exists():
        return []
    return [
        json.loads(line)
        for line in shard.read_text(encoding="utf-8").splitlines()
        if line
    ]


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    init_repo(root)
    return root


def _seed_suspension(repo: Path, event_type: str = "2001") -> str:
    """播种挂起：worker-request gatekeeper 挂产线词 → 3002 含快照。"""
    draft_file = repo.parent / "draft.json"
    draft_file.write_text(_cli_draft("intermediary", event_type), encoding="utf-8")
    code = main(
        [
            "worker-request",
            "intermediary",
            str(repo),
            "--slider",
            "gatekeeper",
            "--draft-file",
            str(draft_file),
        ]
    )
    assert code == 2
    suspended = [e for e in _read_events(repo, "intermediary") if e["event_type"] == "3002"]
    assert len(suspended) == 1
    return suspended[0]["uuid_v7"]


def _approve(repo: Path, required_uuid: str) -> None:
    assert main(["approve", required_uuid, str(repo)]) == 0


class TestSuspensionSnapshot:
    """挂起即留痕：3002 载荷携带原 draft 全量快照（批次⑤a 核心账面）。"""

    def test_snapshot_captures_full_draft(self, repo: Path) -> None:
        required_uuid = _seed_suspension(repo)
        suspended = _read_events(repo, "intermediary")[0]
        assert suspended["event_type"] == "3002"
        assert suspended["uuid_v7"] == required_uuid
        payload = suspended["payload"]
        snapshot = payload["suspended_draft"]
        assert isinstance(snapshot, dict)
        assert snapshot["event_type"] == "2001"
        assert snapshot["writer_id"] == "intermediary"
        assert snapshot["uuid_v7"] == payload["event_uuid_v7"]  # 同 uuid 重建依据
        assert snapshot["intent"] == "worker 写请求"
        assert snapshot["payload"] == {"unit_id": "u-1"}
        assert snapshot["approval_ref"] is None  # 挂起时无 ref（批准后才有）

    def test_suspended_draft_writer_helper(self, repo: Path) -> None:
        """恢复前置（只读）：快照 writer 供 CLI 二次装配（writer 绑定 H3）。"""
        required_uuid = _seed_suspension(repo)
        app = bootstrap(repo)
        assert suspended_draft_writer(app, required_uuid) == "intermediary"


class TestResumeRoundTrip:
    """批准后恢复：快照重建同 uuid → 带 ApprovalRef 重放 checked。"""

    def test_suspend_approve_resume_lands_original_event(
        self, repo: Path, capsys: pytest.CaptureFixture
    ) -> None:
        required_uuid = _seed_suspension(repo)
        _approve(repo, required_uuid)
        capsys.readouterr()  # 冲刷 approve 输出
        code = main(["resume", required_uuid, str(repo)])
        captured = capsys.readouterr()
        assert code == 0, captured.err
        assert "已恢复挂起事件" in captured.err
        receipt = json.loads(captured.out.splitlines()[0])  # stdout 机读单行 Receipt
        assert isinstance(receipt, dict)
        events = _read_events(repo, "intermediary")
        assert [e["event_type"] for e in events] == ["3002", "2001"]
        replayed = events[1]
        suspended_payload = events[0]["payload"]
        assert replayed["uuid_v7"] == suspended_payload["event_uuid_v7"]  # 同 uuid
        assert replayed["writer_id"] == "intermediary"
        assert replayed["payload"] == {"unit_id": "u-1"}
        assert replayed["intent"] == "worker 写请求"
        assert replayed["approval_ref"]["required_id"] == required_uuid
        granted = [
            e for e in _read_events(repo, "main") if e["event_type"] == "3003"
        ]
        assert replayed["approval_ref"]["granted_id"] == granted[0]["uuid_v7"]

    def test_resume_replays_through_full_pipeline(
        self, repo: Path, capsys: pytest.CaptureFixture
    ) -> None:
        """重放走 EWS checked 全管线（链推进/投影可查），非直接落盘旁路。"""
        required_uuid = _seed_suspension(repo)
        _approve(repo, required_uuid)
        assert main(["resume", required_uuid, str(repo)]) == 0
        app = bootstrap(repo)
        events = app.query.ordered_events()
        replayed = [e for e in events if e.event_type == "2001"]
        assert len(replayed) == 1
        assert replayed[0].approval_ref is not None
        assert replayed[0].approval_ref.required_id == required_uuid


class TestResumeFailClosed:
    """恢复前置 fail-closed：五类不可恢复均 exit 2 且不落原事件。"""

    def test_resume_before_approval_rejected(
        self, repo: Path, capsys: pytest.CaptureFixture
    ) -> None:
        required_uuid = _seed_suspension(repo)
        code = main(["resume", required_uuid, str(repo)])
        captured = capsys.readouterr()
        assert code == 2
        assert "未批准" in captured.err
        events = _read_events(repo, "intermediary")
        assert [e["event_type"] for e in events] == ["3002"]  # 原事件未落盘

    def test_resume_after_deny_rejected(
        self, repo: Path, capsys: pytest.CaptureFixture
    ) -> None:
        required_uuid = _seed_suspension(repo)
        assert main(["deny", required_uuid, str(repo)]) == 0
        code = main(["resume", required_uuid, str(repo)])
        captured = capsys.readouterr()
        assert code == 2
        assert "否决" in captured.err
        assert [e["event_type"] for e in _read_events(repo, "intermediary")] == ["3002"]

    def test_resume_non_3002_uuid_rejected(self, repo: Path) -> None:
        """非 3002 uuid（已落账 4003）不可作恢复入口。"""
        draft_file = repo.parent / "draft.json"
        draft_file.write_text(_cli_draft("intermediary"), encoding="utf-8")
        assert main(
            ["worker-request", "intermediary", str(repo), "--draft-file", str(draft_file)]
        ) == 0
        landed = _read_events(repo, "intermediary")[0]
        assert landed["event_type"] == "4003"
        code = main(["resume", landed["uuid_v7"], str(repo)])
        assert code == 2

    def test_resume_without_snapshot_rejected(self, repo: Path) -> None:
        """无快照 3002（批次⑤a 前旧账/id_conflict_resolution 裁决 3002）拒恢复。"""
        app = bootstrap(repo)
        session = new_session(app)
        app.ews.append_event_audit(
            "3002",
            {"session_id": session.session_id, "actor": session.writer_id},
            session,
        )
        bare = app.query.events_of_type("3002")[-1]
        assert "suspended_draft" not in bare.payload
        code = main(["resume", bare.uuid_v7, str(repo)])
        assert code == 2

    def test_double_resume_rejected_one_shot_consumption(
        self, repo: Path, capsys: pytest.CaptureFixture
    ) -> None:
        """一次性消费（架构 8.3）：首落后 ref 已消费，重复 resume 经 PEP
        deny(invalid-approval-ref) 拒——无需自建去重。"""
        required_uuid = _seed_suspension(repo)
        _approve(repo, required_uuid)
        assert main(["resume", required_uuid, str(repo)]) == 0
        capsys.readouterr()
        code = main(["resume", required_uuid, str(repo)])
        captured = capsys.readouterr()
        assert code == 2
        assert "invalid-approval-ref" in captured.err
        events = _read_events(repo, "intermediary")
        # 2001 不重复落；重复消费经 PEP deny 留痕 3001（架构 v5.2 H3）
        assert [e["event_type"] for e in events] == ["3002", "2001", "3001"]
        denied = events[-1]
        assert denied["payload"]["reason_code"] == "invalid-approval-ref"


class TestResumeWriterBinding:
    """快照 writer 与会话绑定一致（架构 v5.1.3 H3）：CLI 自快照装配 + 函数级防线。"""

    def test_resume_suspended_enforces_writer_binding(self, repo: Path) -> None:
        required_uuid = _seed_suspension(repo)
        app = bootstrap(repo)  # 默认 main writer ≠ 快照 writer
        session = new_session(app)
        with pytest.raises(ValueError, match="绑定"):
            resume_suspended(app, session, required_uuid)
