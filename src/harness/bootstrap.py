"""bootstrap：阶段 0 DI 装配（蓝图 §7.1 装配序；顶层模块可 import 任意层）。

- 装配序（交接 §8）：clock → stores → registry → redactor → pdp → pep →
  ews → **pep.bind_audit_sink(ews)**（漏绑即一切 deny RuntimeError，架构
  v5.2 H3）→ replay；
- `init_repo`：被管理仓库的目录结构与策略/规则 starter（幂等：已存在不覆盖）；
- `recover_torn_tails`：D1 会话启动恢复流——逐盘上 writer 检测撕裂尾，
  截断 + 落 4007 `torn_tail_recovered`（**走 checked 路径**，注册表注明）；
  恢复幂等：截断后 torn_tail_bytes 归零，不再重复落 4007；
- `record_replay_findings`：replay 只报告不落盘（只读契约，架构 v5.4.7 ③），
  本函数是"调用方"——findings 经 EWS audit 路径落 3004 `duplicate_detected`
  / 3005 `id_conflict`；幂等防重：以已落审计事件内的 uuid_v7 为准，
  同一发现不重复落（CLI 可反复调用）；
- 阶段 0 形态：注册 CLI 会话 writer（默认 "main"，用户主权）；L6 cli.py
  子命令在 runtime 就绪后承接（蓝图 v0.12 登记迁移点），当前 main.py
  直接调用本模块。
"""

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import uuid_utils

from harness.context.assemble_service import AssembleService
from harness.context.token_estimator import TokenEstimator
from harness.context.view_builder import ViewBuilder
from harness.governance.approval_store import ReplayApprovalStore
from harness.governance.orchestrator import GovOrchestrator
from harness.governance.pdp import RuleBasedPDP
from harness.governance.pep import PEP
from harness.product.signal_projector import SignalProjector
from harness.protocol.canonical import JSONValue
from harness.protocol.decision import AUDIT_EVENT_TYPES
from harness.protocol.event import Event, EventDraft
from harness.protocol.refs import ApprovalRef
from harness.session import SessionContext
from harness.substrate.clock import LocalHlc
from harness.substrate.content_store import FsContentStore
from harness.substrate.event_store import JsonlEventStore
from harness.substrate.git_port import CliGitPort
from harness.substrate.redactor import RegexRedactor
from harness.substrate.view_store import FsViewStore
from harness.substrate.writer_registry import WriterRegistry, WriterSpec
from harness.versioning.commit_service import (
    CommitReceipt,
    CommitRejectedError,
    CommitService,
)
from harness.versioning.event_write_service import (
    EventWriteService,
)
from harness.versioning.event_write_service import (
    PolicyRejected as PolicyRejected,
)
from harness.versioning.query_service import QueryService
from harness.versioning.replay_service import ReplayResult, ReplayService
from harness.versioning.retrospect_index import RetrospectIndex

DEFAULT_WRITER = "main"

#: init 生成的 starter 权限表（策略数据非代码；actor=writer_id 映射，
#: 架构 v5.4.6 ②：CLI 会话 writer "main" 即用户主权）。
STARTER_PERMISSIONS: dict[str, JSONValue] = {
    "default": "deny",
    "rules": [
        {
            "actor": DEFAULT_WRITER,
            "action": "write_event",
            "resource": "*",
            "result": "allow",
            "notes": "CLI 会话 writer（用户主权）",
        },
        {
            "actor": "intermediary",
            "action": "write_event",
            "resource": "*",
            "result": "allow",
        },
        {
            "actor": "worker-*",
            "action": "write_event",
            "resource": "*",
            "result": "allow",
        },
    ],
}

#: starter 脱敏规则表：空规则 = 透传（用户按需替换为 gitleaks 全量规则）。
STARTER_RULES: dict[str, JSONValue] = {"rules": []}


@dataclass(frozen=True)
class App:
    """装配容器（蓝图 §7.1 阶段 0 形态；bootstrap 返回，逐字段注入完毕）。"""

    root: Path
    clock: LocalHlc
    event_store: JsonlEventStore
    content_store: FsContentStore
    view_store: FsViewStore
    registry: WriterRegistry
    redactor: RegexRedactor
    pdp: RuleBasedPDP
    pep: PEP
    ews: EventWriteService
    replay: ReplayService
    query: QueryService
    index: RetrospectIndex
    projector: SignalProjector
    approvals: ReplayApprovalStore
    commit_service: CommitService
    token_estimator: TokenEstimator
    view_builder: ViewBuilder
    assemble: AssembleService
    writer_id: str


def init_repo(root: Path, *, writer_id: str = DEFAULT_WRITER) -> Path:
    """初始化被管理仓库：目录结构 + 策略/规则 starter + git 化（幂等，已存在不覆盖）。

    蓝图：`harness init` 负责两次 init + `.gitattributes` 守则写入
    （架构 §7.4：`*.jsonl text eol=lf`，严禁 merge=union）。
    """
    root = Path(root)
    for d in ("events", "objects", "cas", "views"):
        (root / d).mkdir(parents=True, exist_ok=True)
    policy = root / "policies" / "permissions.json"
    policy.parent.mkdir(parents=True, exist_ok=True)
    if not policy.exists():
        policy.write_text(
            json.dumps(STARTER_PERMISSIONS, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    rules = root / "rules" / "secrets.json"
    rules.parent.mkdir(parents=True, exist_ok=True)
    if not rules.exists():
        rules.write_text(
            json.dumps(STARTER_RULES, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    attrs = root / ".gitattributes"
    if not attrs.exists():
        attrs.write_text(
            "# context-repo Git 守则（架构 §7.4：严禁 merge=union / 禁 rebase）\n"
            "*.jsonl text eol=lf\n"
            "*.jsonl -merge=union\n",
            encoding="utf-8",
        )
    CliGitPort(root).ensure_init()
    return root


def bootstrap(
    root: Path,
    *,
    writer_id: str = DEFAULT_WRITER,
    now_ms: object | None = None,
) -> App:
    """按装配序组装（蓝图 §7.1）；策略/规则缺失即崩（fail-closed，先 init）。"""
    root = Path(root)
    policy_path = root / "policies" / "permissions.json"
    rules_path = root / "rules" / "secrets.json"
    if not policy_path.exists():
        msg = f"缺少权限表 {policy_path}（先跑 harness init）"
        raise FileNotFoundError(msg)
    if not rules_path.exists():
        msg = f"缺少脱敏规则表 {rules_path}（先跑 harness init）"
        raise FileNotFoundError(msg)
    clock = LocalHlc(now_ms)  # type: ignore[arg-type]
    event_store = JsonlEventStore(root)
    content_store = FsContentStore(root)
    view_store = FsViewStore(root)
    registry = WriterRegistry()
    registry.register(
        WriterSpec(
            writer_id=writer_id,
            shard_path=f"events/{writer_id}.jsonl",
            permission_domain="user",
        )
    )
    redactor = RegexRedactor(rules_path)
    pdp = RuleBasedPDP(policy_path)
    pep = PEP(pdp, registry, make_grant_lookup(event_store))
    ews = EventWriteService(pep, event_store, content_store, view_store, clock, redactor)
    pep.bind_audit_sink(ews)  # 装配必经步（交接 §8）
    replay = ReplayService(event_store)
    query = QueryService(replay)  # 蓝图 §7.1 第 4 步：只读门面随重放同批
    index = RetrospectIndex(query)  # F2：回溯索引（provenance 登记解析）
    projector = SignalProjector(query, index)  # F3：信号投影器（拉取式 D16）
    approvals = ReplayApprovalStore(query)  # B3：审批状态视图（3013 pending 校验）
    git_port = CliGitPort(root)
    commit_service = CommitService(git_port, replay)  # 蓝图 §7.1 第 6 步：CommitService
    token_estimator = TokenEstimator()  # 蓝图 §7.1 第 6 步：L3 装配三件套
    view_builder = ViewBuilder(ews)
    assemble_service = AssembleService(
        query, content_store, view_builder, token_estimator, ews
    )
    return App(
        root=root,
        clock=clock,
        event_store=event_store,
        content_store=content_store,
        view_store=view_store,
        registry=registry,
        redactor=redactor,
        pdp=pdp,
        pep=pep,
        ews=ews,
        replay=replay,
        query=query,
        index=index,
        projector=projector,
        approvals=approvals,
        commit_service=commit_service,
        token_estimator=token_estimator,
        view_builder=view_builder,
        assemble=assemble_service,
        writer_id=writer_id,
    )


def commit_and_record(
    app: App, session: SessionContext, subject: str
) -> CommitReceipt | None:
    """语义边界 commit + 拒绝审计（"调用方"先例同 record_replay_findings）。

    CommitRejectedError → 经 EWS audit 路径落 3006 `commit_rejected`
    （payload.reason）→ 返回 None；成功返回 CommitReceipt。
    """
    try:
        return app.commit_service.commit(subject)
    except CommitRejectedError as err:
        app.ews.append_event_audit("3006", {"reason": str(err)}, session)
        return None


def new_session(app: App, session_id: str | None = None) -> SessionContext:
    """CLI 会话上下文：writer = 装配时注册的会话 writer。"""
    return SessionContext(
        session_id=session_id or str(uuid_utils.uuid7()),
        writer_id=app.writer_id,
    )


def recover_torn_tails(app: App, session: SessionContext) -> int:
    """D1 会话启动恢复流：截断撕裂尾 + 落 4007（checked 路径）；返回总恢复字节。

    - 逐**盘上** writer（注册表每启动重建，不可依赖）检测 torn_tail_bytes；
    - 截断（写侧修复，D1）后经 EWS checked 路径落 `torn_tail_recovered`，
      payload 记 (writer_id, discarded_bytes)——记录者是会话 writer；
    - 幂等：截断后字节归零，重跑不再落 4007。
    """
    recovered = 0
    for writer_id in app.event_store.writer_ids():
        torn = app.event_store.torn_tail_bytes(writer_id)
        if torn <= 0:
            continue
        discarded = app.event_store.truncate_torn_tail(writer_id)
        recovered += discarded
        app.ews.append_event_checked(
            EventDraft(
                event_type="4007",
                writer_id=session.writer_id,
                uuid_v7=str(uuid_utils.uuid7()),
                intent="d1-recovery",
                payload={
                    "writer_id": writer_id,
                    "discarded_bytes": discarded,
                },
            ),
            session,
        )
    return recovered


def record_replay_findings(
    app: App, session: SessionContext
) -> ReplayResult:
    """replay findings → EWS audit 路径落盘（架构 v5.4.7 ③ 的"调用方"）。

    幂等防重：以事件流中已落的 3004/3005 审计事件 payload.uuid_v7 为准，
    同一发现只落一次（CLI 反复调用安全）。
    """
    result = app.replay.replay()
    recorded_3004 = {
        _payload_uuid(event) for event in result.events if event.event_type == "3004"
    }
    recorded_3005 = {
        _payload_uuid(event) for event in result.events if event.event_type == "3005"
    }
    for dup in result.duplicates:
        if dup.uuid_v7 in recorded_3004:
            continue
        app.ews.append_event_audit(
            "3004",
            {
                "uuid_v7": dup.uuid_v7,
                "content_hash": dup.content_hash,
                "kept_writer_id": dup.kept_writer_id,
                "kept_seq": dup.kept_seq,
                "duplicate_writer_id": dup.duplicate_writer_id,
                "duplicate_seq": dup.duplicate_seq,
            },
            session,
        )
    for conflict in result.id_conflicts:
        if conflict.uuid_v7 in recorded_3005:
            continue
        app.ews.append_event_audit(
            "3005",
            {
                "uuid_v7": conflict.uuid_v7,
                "copies": [
                    {
                        "writer_id": copy.writer_id,
                        "seq": copy.seq,
                        "content_hash": copy.content_hash,
                    }
                    for copy in conflict.copies
                ],
            },
            session,
        )
    return result


def _payload_uuid(event: object) -> object:
    """审计事件 payload.uuid_v7（缺 payload / 缺键 → None，防重集合安全吸收）。"""
    payload = getattr(event, "payload", None)
    if not isinstance(payload, dict):
        return None
    return payload.get("uuid_v7")


@dataclass(frozen=True)
class ApprovalGap:
    """D3 批准后崩溃缺口：有 approval_granted 但无带该 ref 的原操作事件。"""

    required_id: str
    granted_id: str
    actor: str


GrantLookupImpl = Callable[[str], bool]


def make_grant_lookup(event_store: JsonlEventStore) -> GrantLookupImpl:
    """构造批准有效性查询（注入 PEP；一次性消费语义见 pep.GrantLookup）。"""

    def lookup(granted_id: str) -> bool:
        granted = False
        consumed = False
        for writer_id in event_store.writer_ids():
            for event in event_store.read_shard(writer_id):
                if event.uuid_v7 == granted_id and event.event_type == "3003":
                    granted = True
                ref = event.approval_ref
                if (
                    ref is not None
                    and ref.granted_id == granted_id
                    and event.event_type not in AUDIT_EVENT_TYPES
                ):
                    consumed = True
        return granted and not consumed

    return lookup


def find_event(app: App, event_uuid: str) -> Event | None:
    """按 uuid_v7 在全部分片找事件（审批流校验用；找不到 → None）。"""
    for writer_id in app.event_store.writer_ids():
        for event in app.event_store.read_shard(writer_id):
            if event.uuid_v7 == event_uuid:
                return event
    return None


def grant_approval(
    app: App,
    session: SessionContext,
    required_uuid: str,
    *,
    approved: bool = True,
) -> ApprovalRef | None:
    """用户批准/否决待批请求（架构 8.3 状态机 Pending 出口）。

    - approved=True：落 3003 `approval_granted`（audit 路径），返回
      ApprovalRef(required_id=3002 uuid, granted_id=3003 uuid)——调用方
      重建原 EventDraft（同 uuid，3002 载荷已记 event_uuid_v7）带该 ref
      走 checked 重提交；
    - approved=False：落 **3013 `approval_denied`**（编排代落 → orchestrator 分片，
      A6 迁移：否决不再以 reason_code 落 3001——旧形 approval-rejected 已废弃），
      返回 None；
    - fail-closed：required_uuid 必须是事件流中真实存在的 3002 事件，
      否则 ValueError（伪造/漂移的批准请求不落任何事件）。
    """
    required = find_event(app, required_uuid)
    if required is None or required.event_type != "3002":
        msg = f"未找到 approval_required 事件 {required_uuid!r}（fail-closed）"
        raise ValueError(msg)
    if approved:
        original_uuid = _payload_str(required, "event_uuid_v7")
        receipt = app.ews.append_event_audit(
            "3003",
            {
                "approval_required_uuid": required_uuid,
                "session_id": session.session_id,
                "actor": session.writer_id,
                "event_uuid_v7": original_uuid if original_uuid is not None else "",
            },
            session,
        )
        return ApprovalRef(
            required_id=required_uuid,
            granted_id=receipt.affected_event_ids[0],
        )
    app.ews.append_event_audit(
        "3013",
        {
            "approval_required_uuid": required_uuid,
            "session_id": session.session_id,
            "actor": session.writer_id,
            "decision_source": "human",
        },
        session,
    )
    return None


def make_orchestrator(app: App, session: SessionContext) -> GovOrchestrator:
    """D5 编排代落工厂（grant/revoke/promote/demote/freeze/unfreeze 命令面共用）。

    D8 前置=只读重放校验（chain_breaks 即抛，fail-closed 不代落）；TTL 时钟源
    =墙钟毫秒（与审批仓读时求值同源约定）。
    """

    def replay_check() -> None:
        result = app.replay.replay()
        if result.chain_breaks:
            msg = (
                f"D8 脏流即抛：chain_breaks={len(result.chain_breaks)}"
                "（fail-closed，不代落）"
            )
            raise ValueError(msg)

    return GovOrchestrator(
        app.ews,
        session,
        replay_check=replay_check,
        now_ms=lambda: time.time_ns() // 1_000_000,
        approvals=app.approvals,
    )


def override_decision(app: App, session: SessionContext, decision_ref: str) -> str:
    """2005 用户覆盖（D5：编排代落 → orchestrator 分片）。

    "账永不假"：覆盖不改写既有判定——只追加覆盖事件（2005 编排●，
    审计出口白名单内）。
    """
    if not decision_ref:
        msg = "override 必带判定引用"
        raise ValueError(msg)
    receipt = app.ews.append_event_audit(
        "2005",
        {
            "decision_ref": decision_ref,
            "actor": session.writer_id,
            "decision_source": "human",
        },
        session,
    )
    return receipt.affected_event_ids[0]


def user_inject(
    app: App, session: SessionContext, target_writer: str, instruction: str
) -> str:
    """4018 用户介入（D5：目标角色线——common ● checked 路径，payload 载目标+指令）。"""
    if not target_writer or not instruction:
        msg = "inject 必带目标 writer 与指令"
        raise ValueError(msg)
    draft = EventDraft(
        event_type="4018",
        writer_id=session.writer_id,
        uuid_v7=str(uuid_utils.uuid7()),
        intent="user-inject",
        payload={"target": target_writer, "instruction": instruction},
    )
    receipt = app.ews.append(draft, session)
    return receipt.affected_event_ids[0]


def mark_anchor(app: App, session: SessionContext, note: str) -> str:
    """4019 手动锚点（D5：编排代落 → orchestrator 分片；note 必有——锚点可读）。"""
    if not note:
        msg = "anchor 必带备注"
        raise ValueError(msg)
    receipt = app.ews.append_event_audit(
        "4019",
        {"note": note, "actor": session.writer_id},
        session,
    )
    return receipt.affected_event_ids[0]


def config_set(app: App, session: SessionContext, key: str, value: str) -> str:
    """配置变更（D5：无专用词位 → 0998 收录→升号链）。

    行为类配置变更即事件（初设 §1.4"配置"面）；同型 ≥2 触发升号告警
    （F3 信号投影器 misc-promotion-alert，不变量 8）。
    """
    if not key:
        msg = "config set 必带键名"
        raise ValueError(msg)
    receipt = app.ews.append_event_audit(
        "0998",
        {
            "orig_type": "config-set",
            "key": key,
            "value": value,
            "first_writer": session.writer_id,
        },
        session,
    )
    return receipt.affected_event_ids[0]


def unfreeze_writer(
    app: App, session: SessionContext, target_writer: str, user_approval_ref: str
) -> str:
    """3010 解冻（D5）：回填快照取自目标最近 3009 账上记录（账上可查，不凭记忆）。

    前置 fail-closed：目标无 3009、或最近记录已是 3010（已解冻）即抛；
    只认用户侧批准引用（触发表硬规则——orchestrator.unfreeze 内校验）。
    """
    if not user_approval_ref:
        msg = "解冻只认用户侧批准引用（触发表硬规则）"
        raise ValueError(msg)
    trail = [
        event
        for event in app.query.ordered_events()
        if event.event_type in ("3009", "3010")
        and (event.payload or {}).get("target") == target_writer
    ]
    if not trail or trail[-1].event_type == "3010":
        msg = f"目标 {target_writer!r} 无待解冻的 3009 记录（fail-closed）"
        raise ValueError(msg)
    snapshot = (trail[-1].payload or {}).get("snapshot")
    if not isinstance(snapshot, dict) or not snapshot:
        msg = f"目标 {target_writer!r} 的 3009 快照缺失（解冻回填依据不存在）"
        raise ValueError(msg)
    return make_orchestrator(app, session).unfreeze(
        target_writer, snapshot, user_approval_ref=user_approval_ref
    )


def detect_approval_gaps(app: App) -> tuple[ApprovalGap, ...]:
    """D3 检测（架构 7.2 批准后崩溃中间态）：重放全序事件流找缺口。

    有 approval_granted 但没有任何非审计事件带该 granted_id 的
    approval_ref → 批准了但原操作未执行（崩溃），交人工裁决。
    """
    result = app.replay.replay()
    granted_events: dict[str, Event] = {}
    consumed: set[str] = set()
    for event in result.events:
        if event.event_type == "3003":
            granted_events[event.uuid_v7] = event
    for event in result.events:
        ref = event.approval_ref
        if ref is not None and event.event_type not in AUDIT_EVENT_TYPES:
            consumed.add(ref.granted_id)
    gaps = []
    for granted_id, granted_event in granted_events.items():
        if granted_id in consumed:
            continue
        payload = granted_event.payload if isinstance(granted_event.payload, dict) else {}
        gaps.append(
            ApprovalGap(
                required_id=str(payload.get("approval_required_uuid", "")),
                granted_id=granted_id,
                actor=str(payload.get("actor", "")),
            )
        )
    return tuple(sorted(gaps, key=lambda gap: gap.granted_id))


def _payload_str(event: Event, key: str) -> str | None:
    """事件 payload 字符串字段安全取值（缺 payload / 非字符串 → None）。"""
    payload = event.payload
    if not isinstance(payload, dict):
        return None
    value = payload.get(key)
    return value if isinstance(value, str) else None
