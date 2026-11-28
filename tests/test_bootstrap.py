"""bootstrap / CLI 证人（蓝图 §7.1 装配序；D1 会话启动恢复流；findings 落盘）。

全真实组件集成（真 PEP+PDP+Store+Clock+Redactor），覆盖：
- 装配序完整（bind_audit_sink 必经——audit 路径写一个不 RuntimeError）；
- init_repo 幂等（starter 不覆盖用户自定义）；
- D1 恢复流：金样本 torn_tail 语料 → 截断 55 字节 + 4007 落盘 + 重跑幂等；
- findings 落盘：3004/3005 经 audit 路径 + uuid 幂等防重；
- main.py 子命令冒烟（argv 直接调用，等价 CLI）。
"""

import json
import shutil
from pathlib import Path

from harness.bootstrap import (
    App,
    bootstrap,
    init_repo,
    new_session,
    record_replay_findings,
    recover_torn_tails,
)
from harness.main import main
from harness.protocol.decision import AUDIT_WRITER_ID
from harness.substrate.event_store import JsonlEventStore

CORPUS = Path(__file__).resolve().parent / "golden" / "torn_tail_corpus"


def make_repo(tmp_path: Path) -> Path:
    return init_repo(tmp_path / "repo")


def put_shard(repo: Path, writer: str, case: str) -> None:
    """把金样本语料放进分片（writer="main" 语料，用于 D1/findings 场景）。"""
    shard = repo / "events" / f"{writer}.jsonl"
    shard.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(CORPUS / case, shard)


class TestInitRepo:
    def test_layout_created(self, tmp_path: Path) -> None:
        repo = init_repo(tmp_path / "repo")
        for d in ("events", "objects", "cas", "views"):
            assert (repo / d).is_dir()
        assert (repo / "policies" / "permissions.json").is_file()
        assert (repo / "rules" / "secrets.json").is_file()

    def test_starter_permissions_valid_for_pdp(self, tmp_path: Path) -> None:
        """starter 权限表必须能被 RuleBasedPDP 加载（加载即校验 fail-closed）。"""
        repo = make_repo(tmp_path)
        app = bootstrap(repo)
        assert app.pdp is not None

    def test_idempotent_does_not_overwrite(self, tmp_path: Path) -> None:
        """幂等：二次 init 不覆盖用户已改的策略表。"""
        repo = make_repo(tmp_path)
        policy = repo / "policies" / "permissions.json"
        table = json.loads(policy.read_text(encoding="utf-8"))
        table["rules"].append(
            {"actor": "auditor", "action": "write_event", "resource": "*", "result": "allow"}
        )
        policy.write_text(json.dumps(table, ensure_ascii=False), encoding="utf-8")
        init_repo(repo)
        assert "auditor" in policy.read_text(encoding="utf-8")


class TestBootstrap:
    def test_assembly_order_and_types(self, tmp_path: Path) -> None:
        app = bootstrap(make_repo(tmp_path))
        assert isinstance(app, App)
        assert app.event_store.writer_ids() == ()
        assert app.writer_id == "main"

    def test_audit_sink_bound(self, tmp_path: Path) -> None:
        """装配必经步证人：bind_audit_sink 后 audit 路径可用（不 RuntimeError）。

        零审计拒绝 fail-closed（架构 v5.2 H3）：未绑定即 RuntimeError——
        装配序正确则这里必须成功落一个审计事件。
        """
        app = bootstrap(make_repo(tmp_path))
        session = new_session(app)
        app.ews.append_event_audit("pep_denied", {"probe": "bind-check"}, session)
        events = list(app.event_store.read_shard(session.writer_id))
        assert len(events) == 1
        assert events[0].event_type == "pep_denied"

    def test_missing_policy_fails_closed(self, tmp_path: Path) -> None:
        repo = make_repo(tmp_path)
        (repo / "policies" / "permissions.json").unlink()
        try:
            bootstrap(repo)
        except FileNotFoundError as err:
            assert "harness init" in str(err)
        else:
            raise AssertionError("缺权限表必须 FileNotFoundError（fail-closed）")


class TestD1Recovery:
    def test_corpus_torn_tail_recovered_once(self, tmp_path: Path) -> None:
        """D1 闭环（会话启动恢复流）：截断 55 字节 + 4007 落盘；重跑幂等。"""
        repo = make_repo(tmp_path)
        put_shard(repo, "main", "torn_tail.jsonl")
        app = bootstrap(repo)
        session = new_session(app)
        assert recover_torn_tails(app, session) == 55
        events = list(app.event_store.read_shard("main"))
        assert len(events) == 5  # 4 完整 + 4007
        assert events[-1].event_type == "torn_tail_recovered"
        assert events[-1].payload == {"writer_id": "main", "discarded_bytes": 55}
        # 截断已发生：文件尾闭合、torn 归零
        assert app.event_store.torn_tail_bytes("main") == 0
        # 幂等：再跑不再截断、不再落 4007
        assert recover_torn_tails(app, session) == 0
        assert len(list(app.event_store.read_shard("main"))) == 5

    def test_clean_shard_no_recovery(self, tmp_path: Path) -> None:
        repo = make_repo(tmp_path)
        put_shard(repo, "main", "clean.jsonl")
        app = bootstrap(repo)
        session = new_session(app)
        assert recover_torn_tails(app, session) == 0
        assert len(list(app.event_store.read_shard("main"))) == 4

    def test_4007_walks_checked_path(self, tmp_path: Path) -> None:
        """4007 走 checked（注册表注明）：deny 策略下恢复即 PolicyRejected。"""
        from harness.versioning.event_write_service import PolicyRejected

        repo = make_repo(tmp_path)
        put_shard(repo, "main", "torn_tail.jsonl")
        # 换成全 deny 权限表（加载即校验通过：default 显式 deny）
        policy = repo / "policies" / "permissions.json"
        policy.write_text(
            json.dumps({"default": "deny", "rules": []}, ensure_ascii=False),
            encoding="utf-8",
        )
        app_deny = bootstrap(repo)
        session = new_session(app_deny)
        assert app_deny.event_store.torn_tail_bytes("main") == 55  # 语料自检：尚未恢复
        try:
            recover_torn_tails(app_deny, session)
        except PolicyRejected:
            pass  # checked 路径被 PEP 拒绝——证明 4007 不过 audit 旁路
        else:
            raise AssertionError("deny 策略下 4007 必须走 checked 被 PolicyRejected")


class TestRecordFindings:
    def test_duplicate_recorded_once(self, tmp_path: Path) -> None:
        """worker-a 抄送 main 行 → 3004 落盘一次；重跑幂等不重复落。"""
        repo = make_repo(tmp_path)
        put_shard(repo, "main", "clean.jsonl")
        shutil.copy(repo / "events" / "main.jsonl", repo / "events" / "worker-a.jsonl")
        app = bootstrap(repo)
        session = new_session(app)
        result = record_replay_findings(app, session)
        assert len(result.duplicates) == 4  # 4 行全抄送
        events = list(app.event_store.read_shard(AUDIT_WRITER_ID))
        audit_3004 = [e for e in events if e.event_type == "duplicate_detected"]
        assert len(audit_3004) == 4
        assert all(e.payload["duplicate_writer_id"] == "worker-a" for e in audit_3004)
        # 幂等：重跑不重复落
        record_replay_findings(app, session)
        events2 = list(app.event_store.read_shard(AUDIT_WRITER_ID))
        assert len([e for e in events2 if e.event_type == "duplicate_detected"]) == 4

    def test_id_conflict_recorded_once(self, tmp_path: Path) -> None:
        """同 uuid 异内容 → 3005 落盘一次（副本坐标进 payload）；重跑幂等。"""
        repo = make_repo(tmp_path)
        app = bootstrap(repo)
        session = new_session(app)
        # 经 EWS 正常写两行，然后手改 worker-a 分片同一 uuid 的 intent（异内容）
        for i in range(2):
            app.ews.append_event_checked(
                _draft("route_decision", f"01936b0a-7c00-7000-8000-00000000000{i}"),
                session,
            )
        shard = repo / "events" / "main.jsonl"
        lines = shard.read_text(encoding="utf-8").splitlines()
        repo.mkdir(parents=True, exist_ok=True)
        variant = json.loads(lines[0])
        variant["writer_id"] = "worker-a"
        variant["intent"] = "conflicting-copy"
        (repo / "events" / "worker-a.jsonl").write_text(
            json.dumps(variant, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        result = record_replay_findings(app, session)
        assert len(result.id_conflicts) == 1
        events = list(app.event_store.read_shard(AUDIT_WRITER_ID))
        audit_3005 = [e for e in events if e.event_type == "id_conflict"]
        assert len(audit_3005) == 1
        copies = audit_3005[0].payload["copies"]
        assert isinstance(copies, list) and len(copies) == 2
        record_replay_findings(app, session)
        events2 = list(app.event_store.read_shard(AUDIT_WRITER_ID))
        assert len([e for e in events2 if e.event_type == "id_conflict"]) == 1


def _draft(event_type: str, uuid_v7: str):
    from harness.protocol.event import EventDraft

    return EventDraft(
        event_type=event_type,
        writer_id="main",
        uuid_v7=uuid_v7,
        intent="bootstrap-test",
        decision="allow",
    )


class TestCliCommands:
    def test_init_replay_status_smoke(self, tmp_path: Path) -> None:
        """main(argv) 冒烟：init → status（空）→ replay（零发现）。"""
        repo = tmp_path / "repo"
        assert main(["init", str(repo)]) == 0
        assert (repo / "policies" / "permissions.json").is_file()
        assert main(["status", str(repo)]) == 0
        assert main(["replay", str(repo)]) == 0

    def test_replay_after_torn_tail(self, tmp_path: Path) -> None:
        """CLI 全链路：init → 放撕裂语料 → replay 触发 D1 恢复 + 4007。"""
        repo = tmp_path / "repo"
        main(["init", str(repo)])
        put_shard(repo, "main", "torn_tail.jsonl")
        assert main(["replay", str(repo)]) == 0
        store = JsonlEventStore(repo)
        events = list(store.read_shard("main"))
        assert events[-1].event_type == "torn_tail_recovered"
        assert store.torn_tail_bytes("main") == 0

    def test_replay_missing_init_hint(self, tmp_path: Path) -> None:
        """未 init 直接 replay → 退出码 2 + 提示（fail-closed 但友好）。"""
        empty = tmp_path / "empty"
        empty.mkdir()
        assert main(["replay", str(empty)]) == 2
