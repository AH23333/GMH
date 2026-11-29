"""DelegateRuntime 证人（C1）：十九边主链/状态重建/落账人纪律/守卫。

事件源状态：跨 Runtime 实例重建（重启后 state_of 恢复，G6）；
落账人纪律：错位即 ValueError；报告=生成型四元 hash；终态一次。
"""

import json
from pathlib import Path

import uuid_utils

from harness.governance.pdp import RuleBasedPDP
from harness.governance.pep import PEP
from harness.runtime.delegate_runtime import DelegateRuntime, DelegationState
from harness.session import SessionContext
from harness.substrate.clock import LocalHlc
from harness.substrate.content_store import FsContentStore
from harness.substrate.event_store import JsonlEventStore
from harness.substrate.redactor import RegexRedactor
from harness.substrate.view_store import FsViewStore
from harness.substrate.writer_registry import WriterRegistry, WriterSpec
from harness.versioning.event_write_service import EventWriteService
from harness.versioning.query_service import QueryService
from harness.versioning.replay_service import ReplayService

MEDIATOR = "intermediary"
WORKER = "worker-7f3a"


def _write_json(path: Path, table: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(table, ensure_ascii=False), encoding="utf-8")
    return path


class Harness:
    """真组件装配：中介/worker 双会话 + 注册表 + 任务书检查器。"""

    def __init__(self, tmp_path: Path) -> None:
        self.repo = tmp_path / "repo"
        self.repo.mkdir(exist_ok=True)
        registry = WriterRegistry()
        for w in (MEDIATOR, WORKER):
            registry.register(
                WriterSpec(writer_id=w, shard_path=f"events/{w}.jsonl",
                           permission_domain="main")
            )
        self.taskbooks: set[str] = set()
        self.alive_workers: set[str] = {WORKER}
        self.ews = EventWriteService(
            pep=PEP(
                RuleBasedPDP(
                    _write_json(
                        tmp_path / "policies" / "permissions.json",
                        {
                            "default": "deny",
                            "actors": {
                                # 评审 §2 中介行子集：task/batch/view 段覆盖
                                # 4010-4014/4021(w,task)、4006(w,batch)、
                                # 4016/4017(s,view)
                                MEDIATOR: {
                                    "self": "rwmxc",
                                    "task": "rw",
                                    "batch": "rmw",
                                    "view": "rms",
                                },
                                # 评审 §2 子AI 行 + 测试 rig 注记：边8 落账=
                                # 目标角色（4018→(o,task)），rig 授 worker 段 o
                                # 以见证落账人纪律；生产面 o=仅用户（评审 §2），
                                # 介入经 user_inject（main）或批准链
                                WORKER: {"self": "rwmxc", "task": "rwo"},
                            },
                        },
                    )
                ),
                registry,
            ),
            event_store=JsonlEventStore(self.repo),
            content_store=FsContentStore(self.repo),
            view_store=FsViewStore(self.repo),
            clock=LocalHlc(now_ms=lambda: 1_700_000_000_000),
            redactor=RegexRedactor(
                _write_json(tmp_path / "rules" / "secrets.json", {"rules": []})
            ),
        )
        self.ews._pep.bind_audit_sink(self.ews)
        self.query = QueryService(ReplayService(self.ews._event_store))
        self._runtime = None

    def runtime(self) -> DelegateRuntime:
        if self._runtime is None:
            self._runtime = DelegateRuntime(
                ews=self.ews,
                query=self.query,
                taskbook_exists=lambda ref: ref in self.taskbooks,
                worker_alive=lambda w: w in self.alive_workers,
                delegator_check=lambda w: w == MEDIATOR,
            )
        return self._runtime

    def mediator(self) -> SessionContext:
        return SessionContext(session_id="m-1", writer_id=MEDIATOR)

    def worker(self) -> SessionContext:
        return SessionContext(session_id="w-1", writer_id=WORKER)

    def seed_taskbook(self) -> str:
        ref = f"tb-{uuid_utils.uuid7()}"
        self.taskbooks.add(ref)
        return ref

    def report_args(self) -> dict:
        return {
            "input_hash": "1" * 64,
            "model": "test-model",
            "prompt_version": "pv-1",
            "output_hash": "e" * 64,
        }


def test_open_lands_4010_and_starts_draft(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    ref = h.seed_taskbook()
    did = h.runtime().open(ref, WORKER, str(uuid_utils.uuid7()), h.mediator())
    assert h.runtime().state_of(did) == DelegationState.DRAFT
    events = list(h.ews._event_store.read_shard(MEDIATOR))
    assert events[0].event_type == "4010"
    assert events[0].payload["worker"] == WORKER


def test_open_guard_taskbook_missing(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    try:
        h.runtime().open("tb-missing", WORKER, str(uuid_utils.uuid7()), h.mediator())
    except ValueError as err:
        assert "任务书未入对象库" in str(err)
    else:
        raise AssertionError("边1 守卫缺失")


def test_happy_path_to_completed(tmp_path: Path) -> None:
    """主链：边1 起草→边2 接受+4012 生效→边13 汇报→边14 批次关闭完成。"""
    h = Harness(tmp_path)
    rt = h.runtime()
    did = rt.open(h.seed_taskbook(), WORKER, str(uuid_utils.uuid7()), h.mediator())
    accepted, context = rt.accept(did, h.worker())
    assert rt.state_of(did) == DelegationState.ACTIVE
    assert accepted != context  # 4015+4012 两笔
    rt.report(did, {"claims_issue": 0}, session=h.worker(), **h.report_args())
    assert rt.state_of(did) == DelegationState.REPORTED
    rt.complete(did, h.mediator())
    assert rt.state_of(did) == DelegationState.COMPLETED


def test_report_is_generated_event(tmp_path: Path) -> None:
    """4011=生成型：四元 hash 必有（评审 4011 行）。"""
    h = Harness(tmp_path)
    rt = h.runtime()
    did = rt.open(h.seed_taskbook(), WORKER, str(uuid_utils.uuid7()), h.mediator())
    rt.accept(did, h.worker())
    rt.report(did, {"claims_issue": 1}, session=h.worker(), **h.report_args())
    events = [e for e in h.query.ordered_events() if e.event_type == "4011"]
    assert events[0].input_hash == "1" * 64
    assert events[0].model == "test-model"
    assert events[0].prompt_version == "pv-1"
    assert events[0].output_hash == "e" * 64


def test_report_once_only(tmp_path: Path) -> None:
    """终态一次（S9）：汇报后重复 4011 被转移表拒。"""
    h = Harness(tmp_path)
    rt = h.runtime()
    did = rt.open(h.seed_taskbook(), WORKER, str(uuid_utils.uuid7()), h.mediator())
    rt.accept(did, h.worker())
    rt.report(did, {"claims_issue": 0}, session=h.worker(), **h.report_args())
    try:
        rt.report(did, {"claims_issue": 0}, session=h.worker(), **h.report_args())
    except ValueError as err:
        assert "转移表" in str(err)
    else:
        raise AssertionError("4011 终态一次必须拒绝")


def test_reject_branch_and_reopen(tmp_path: Path) -> None:
    """边3 拒绝附理由→拒绝；边4 改稿重发=新 4010→起草（新 delegation_id）。"""
    h = Harness(tmp_path)
    rt = h.runtime()
    did = rt.open(h.seed_taskbook(), WORKER, str(uuid_utils.uuid7()), h.mediator())
    rt.reject(did, "任务书缺输入样例", h.worker())
    assert rt.state_of(did) == DelegationState.REJECTED
    new_did = rt.re_open(did, h.seed_taskbook(), str(uuid_utils.uuid7()), h.mediator())
    assert new_did != did
    assert rt.state_of(new_did) == DelegationState.DRAFT


def test_pause_resume_requires_mediator_and_approval(tmp_path: Path) -> None:
    """边5 守卫=批准字段；落账人纪律=中介（worker 调用即拒）。"""
    h = Harness(tmp_path)
    rt = h.runtime()
    did = rt.open(h.seed_taskbook(), WORKER, str(uuid_utils.uuid7()), h.mediator())
    rt.accept(did, h.worker())
    try:
        rt.pause(did, "ap-1", h.worker())  # worker 越权暂停
    except ValueError as err:
        assert "落账人纪律" in str(err)
    else:
        raise AssertionError("暂停落账人=中介")
    try:
        rt.pause(did, "", h.mediator())  # 缺批准字段
    except ValueError as err:
        assert "批准字段" in str(err)
    else:
        raise AssertionError("边5 守卫缺失")
    rt.pause(did, "ap-1", h.mediator())
    assert rt.state_of(did) == DelegationState.PAUSED
    rt.resume(did, h.mediator())
    assert rt.state_of(did) == DelegationState.ACTIVE


def test_accept_guard_worker_alive(tmp_path: Path) -> None:
    """边2 守卫=worker 活跃。"""
    h = Harness(tmp_path)
    h.alive_workers.clear()
    rt = h.runtime()
    did = rt.open(h.seed_taskbook(), WORKER, str(uuid_utils.uuid7()), h.mediator())
    try:
        rt.accept(did, h.worker())
    except ValueError as err:
        assert "不活跃" in str(err)
    else:
        raise AssertionError("边2 守卫缺失")


def test_worker_cannot_open(tmp_path: Path) -> None:
    """边1 落账人=中介（4010 由委派方发出）。"""
    h = Harness(tmp_path)
    try:
        h.runtime().open(h.seed_taskbook(), WORKER, str(uuid_utils.uuid7()), h.worker())
    except ValueError as err:
        assert "delegate" in str(err)
    else:
        raise AssertionError("4010 发起权=中介唯一（delegate 段）")


def test_state_survives_restart(tmp_path: Path) -> None:
    """事件源状态：新 Runtime 实例（重启）重建同状态（G6）。"""
    h = Harness(tmp_path)
    did = h.runtime().open(h.seed_taskbook(), WORKER, str(uuid_utils.uuid7()), h.mediator())
    h.runtime().accept(did, h.worker())
    h.runtime().pause(did, "ap-1", h.mediator())
    fresh = DelegateRuntime(
        ews=h.ews,
        query=h.query,
        taskbook_exists=lambda ref: ref in h.taskbooks,
        worker_alive=lambda w: w in h.alive_workers,
        delegator_check=lambda w: w == MEDIATOR,
    )
    assert fresh.state_of(did) == DelegationState.PAUSED


def test_unknown_delegation_none(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    assert h.runtime().state_of("0194dead-0000-7000-8000-00000000dead") is None


def test_mediator_cannot_accept(tmp_path: Path) -> None:
    """边2 落账人=worker（4015 由被委派方表态）。"""
    h = Harness(tmp_path)
    did = h.runtime().open(h.seed_taskbook(), WORKER, str(uuid_utils.uuid7()), h.mediator())
    try:
        h.runtime().accept(did, h.mediator())
    except ValueError as err:
        assert "落账人纪律" in str(err)
    else:
        raise AssertionError("accept 落账人=worker")


# ---------- C2：请求输入应答环与修订/介入 ----------


def _open_active(h) -> str:
    did = h.runtime().open(h.seed_taskbook(), WORKER, str(uuid_utils.uuid7()), h.mediator())
    h.runtime().accept(did, h.worker())
    return did


def test_await_input_loop(tmp_path: Path) -> None:
    """边9→边10 环：worker 缺输入自落 4021 → 中介 4013 作答（输入随新任务书）→ 生效。"""
    h = Harness(tmp_path)
    rt = h.runtime()
    did = _open_active(h)
    rt.await_input(did, "缺少输入样例", "需求歧义", h.worker())
    assert rt.state_of(did) == DelegationState.AWAITING_INPUT
    ref = h.seed_taskbook()
    rt.amend(did, ref, h.mediator())
    assert rt.state_of(did) == DelegationState.ACTIVE
    words = [e.event_type for e in h.query.ordered_events()
             if e.uuid_v7 == did or (e.payload or {}).get("delegation_id") == did]
    assert words == ["4010", "4015", "4012", "4021", "4013"]


def test_await_input_only_by_worker(tmp_path: Path) -> None:
    """边9 落账人=worker（缺输入的是被委派方）。"""
    h = Harness(tmp_path)
    did = _open_active(h)
    try:
        h.runtime().await_input(did, "x", "y", h.mediator())
    except ValueError as err:
        assert "落账人纪律" in str(err)
    else:
        raise AssertionError("await_input 落账人=worker")


def test_amend_stays_active(tmp_path: Path) -> None:
    """边7：修订=生效自循环（4013，任务书经引用到达）。"""
    h = Harness(tmp_path)
    did = _open_active(h)
    h.runtime().amend(did, h.seed_taskbook(), h.mediator())
    assert h.runtime().state_of(did) == DelegationState.ACTIVE
    try:
        h.runtime().amend(did, "tb-missing", h.mediator())
    except ValueError as err:
        assert "任务书未入对象库" in str(err)
    else:
        raise AssertionError("修订内容经引用到达（守卫）")


def test_amend_only_by_mediator(tmp_path: Path) -> None:
    """边7/10 落账人=中介（修订是任务级引导）。"""
    h = Harness(tmp_path)
    did = _open_active(h)
    try:
        h.runtime().amend(did, h.seed_taskbook(), h.worker())
    except ValueError as err:
        assert "落账人纪律" in str(err)
    else:
        raise AssertionError("amend 落账人=中介")


def test_inject_lands_in_target_shard(tmp_path: Path) -> None:
    """边8：4018 落账=目标角色（worker 分片），生效自循环。"""
    h = Harness(tmp_path)
    did = _open_active(h)
    h.runtime().inject(did, "优先处理边缘用例", h.worker())
    assert h.runtime().state_of(did) == DelegationState.ACTIVE
    events = [e for e in h.ews._event_store.read_shard(WORKER)
              if e.event_type == "4018"]
    assert events[0].payload["instruction"] == "优先处理边缘用例"


def test_inject_rejects_mediator(tmp_path: Path) -> None:
    """边8 落账人=目标角色（4018 由被介入方落账）。"""
    h = Harness(tmp_path)
    did = _open_active(h)
    try:
        h.runtime().inject(did, "x", h.mediator())
    except ValueError as err:
        assert "落账人纪律" in str(err)
    else:
        raise AssertionError("inject 落账人=目标角色")


# ---------- C3：调查线只读模板 + 孤儿发射 ----------


def _open_investigate(h) -> str:
    did = h.runtime().open(h.seed_taskbook(), WORKER, str(uuid_utils.uuid7()),
                           h.mediator(), line="investigate")
    h.runtime().accept(did, h.worker())
    return did


def test_investigative_line_blocks_amend(tmp_path: Path) -> None:
    """调查线无修订通道（纯只读；缺证走 0003 结论+2001 未证实）。"""
    h = Harness(tmp_path)
    did = _open_investigate(h)
    try:
        h.runtime().amend(did, h.seed_taskbook(), h.mediator())
    except ValueError as err:
        assert "调查线" in str(err)
    else:
        raise AssertionError("调查线禁修订")


def test_investigative_line_blocks_retract(tmp_path: Path) -> None:
    """调查线无撤回通道。"""
    h = Harness(tmp_path)
    did = _open_investigate(h)
    try:
        h.runtime().retract(did, h.mediator())
    except ValueError as err:
        assert "调查线" in str(err)
    else:
        raise AssertionError("调查线禁撤回")


def test_investigative_line_blocks_await_input(tmp_path: Path) -> None:
    """调查线不设请求输入（4021 行明文：调查线不设）。"""
    h = Harness(tmp_path)
    did = _open_investigate(h)
    try:
        h.runtime().await_input(did, "x", "y", h.worker())
    except ValueError as err:
        assert "调查线" in str(err)
    else:
        raise AssertionError("调查线禁请求输入")


def test_investigative_line_report_still_works(tmp_path: Path) -> None:
    """调查线结论走 4011（生成型）——只读限制不挡汇报边。"""
    h = Harness(tmp_path)
    did = _open_investigate(h)
    h.runtime().report(did, {"verdict": "未证实"}, session=h.worker(), **h.report_args())
    assert h.runtime().state_of(did) == DelegationState.REPORTED


def test_emit_orphan_lands_2007(tmp_path: Path) -> None:
    """边15：2007 孤儿（中介落账）→ 状态孤儿；worker 死亡前置。"""
    h = Harness(tmp_path)
    rt = h.runtime()
    did = rt.open(h.seed_taskbook(), WORKER, str(uuid_utils.uuid7()), h.mediator())
    rt.accept(did, h.worker())
    h.alive_workers.clear()  # worker 死
    rt.emit_orphan(did, h.mediator())
    assert rt.state_of(did) == DelegationState.ORPHAN
    events = [e for e in h.query.ordered_events() if e.event_type == "2007"]
    assert events[0].payload["delegation_id"] == did


def test_emit_orphan_rejects_alive_worker(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    did = h.runtime().open(h.seed_taskbook(), WORKER, str(uuid_utils.uuid7()), h.mediator())
    h.runtime().accept(did, h.worker())
    try:
        h.runtime().emit_orphan(did, h.mediator())
    except ValueError as err:
        assert "非孤儿" in str(err)
    else:
        raise AssertionError("worker 活跃非孤儿")
