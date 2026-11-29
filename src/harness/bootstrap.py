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
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from pathlib import Path

import uuid_utils

from harness.context.assemble_service import AssembleService
from harness.context.token_estimator import TokenEstimator
from harness.context.view_builder import ViewBuilder
from harness.governance.approval_store import ReplayApprovalStore
from harness.governance.orchestrator import GovOrchestrator
from harness.governance.pdp import RuleBasedPDP
from harness.governance.pep import PEP
from harness.governance.router import Router
from harness.product.signal_projector import SignalProjector
from harness.protocol.canonical import JSONValue, sha256_hex
from harness.protocol.decision import AUDIT_EVENT_TYPES
from harness.protocol.event import Event, EventDraft
from harness.protocol.receipt import Receipt
from harness.protocol.refs import ApprovalRef, ContentRef
from harness.runtime.delegate_runtime import DelegateRuntime
from harness.runtime.session_runtime import SessionRuntime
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

#: init 生成的 starter 权限表（策略数据非代码；域表形，评审 §2 权限码域表）。
#: 三行对齐评审 §2 域表行：main=用户行（all: 全域简写 + git/audit 专属段）；
#: intermediary=中介行；worker-*=子AI 行（CLI 拉起 worker 会话按模式匹配）。
STARTER_PERMISSIONS: dict[str, JSONValue] = {
    "default": "deny",
    "actors": {
        DEFAULT_WRITER: {
            "all": "rwmdxscgaoyG",
            "git": "Gw",
            "audit": "rm",
        },
        "intermediary": {
            "self": "rwmxcGg",
            "task": "rw",
            "unit": "rmw",
            "batch": "rmw",
            "runtime": "rm",
            "file": "rw",
            "skill": "r",
            "tools:mcp": "rx",
            "view": "rms",
            "delegate": "d",
            "git": "G",
        },
        "worker-*": {
            "self": "rwmxc",
            "task": "rw",
            "runtime": "rm",
            "file": "rw",
            "tools:mcp": "rx",
            "skill": "r",
            "view": "rm",
        },
    },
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
    delegate: DelegateRuntime
    router: Router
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
    # 冻结保留集接线（评审 §2.1 3009 / L84 两平面分立）：PDP 判定含角色
    # 当前态投影——bind 于 query 构造后（同 bind_audit_sink 回绑模式）；
    # frozen 态动作字母按保留集（r,m）置空，其余 deny（reason_code=
    # "writer-suspended"）。verify_chain=False 与 EWS 读时投影同款。
    pdp.bind_role_state(
        lambda writer: (
            "frozen" if writer in query.frozen_writers(verify_chain=False) else "normal"
        )
    )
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
    session_runtime = SessionRuntime(root)  # 运行态锁件（worker_alive 死亡判定信号源）
    delegate = DelegateRuntime(
        ews=ews,
        query=query,
        taskbook_exists=_taskbook_exists_in_store(root),
        worker_alive=session_runtime.is_alive,
        # 4010 发起权收口（评审 §2 delegate 域=d）：域表 delegate 段；
        # 懒求值——pdp/bind_role_state 已装配完毕，调用时按当前域表判定。
        delegator_check=lambda writer: (
            pdp.decide(writer, "d", "delegate").result == "allow"
        ),
    )
    router = Router(
        rules=(),
        default=writer_id,  # DM-07 阶段 0：无规则=default 自路由（规则 DSL 随输入面批次）
        ews=ews,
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
        delegate=delegate,
        router=router,
        writer_id=writer_id,
    )


def _taskbook_exists_in_store(root: Path):
    """任务书引用 → 对象库存在判定（H-H1 接线）：ref 形如裸 hash 或
    `sha256:` 前缀，落 `objects/` 下同名文件即真；路径逃逸形（分隔符/
    点段）恒 False（fail-closed）。"""

    def check(ref: str) -> bool:
        name = ref[7:] if ref.startswith("sha256:") else ref
        if not name or "/" in name or "\\" in name or name in (".", ".."):
            return False
        return (root / "objects" / name).is_file()

    return check


def validate_session_binding(app: App, session: SessionContext) -> None:
    """DM-02 一致性绑定（H-H3）：会话声明的 unit_id/batch_id 须对应账上
    **开启且未关闭**的同类（4003 开/4004 未关、4005 开/4006 未关）——
    伪造上下文 fail-closed 拒；None 不校验（未声明）。

    折叠态取自 L2 投影原语 fold_pair_state（批次②：三处流归并归一，
    评审 L84 两平面分立）；消费面=会话声明链路（worker-request 会话
    字段扩展时接线，阶段 0 留位：函数级生产者先立，接线随消费面批次）。
    """
    checks = (
        (session.unit_id, "4003", "4004", "unit_id", "unit"),
        (session.batch_id, "4005", "4006", "batch_id", "batch"),
    )
    for id_value, open_code, close_code, id_key, label in checks:
        if id_value is None:
            continue
        state = app.query.fold_pair_state(open_code, close_code, id_key)
        if not state.get(id_value, False):
            msg = (
                f"DM-02 绑定：会话声明 {label}={id_value!r} 在账上无未关闭的"
                f"开启态（{open_code} 开、{close_code} 未关）——fail-closed"
            )
            raise ValueError(msg)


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


def new_session(
    app: App, session_id: str | None = None, slider: str | None = None
) -> SessionContext:
    """CLI 会话上下文：writer = 装配时注册的会话 writer。

    slider：P24 滑轨档位（三次 L535 IntegrationCLI 档位锚点），缺省 None
    =闸关闭；构造期 SessionContext 校验（非法档 fail-closed）。
    """
    return SessionContext(
        session_id=session_id or str(uuid_utils.uuid7()),
        writer_id=app.writer_id,
        slider=slider,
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


#: 悬空调用补合成的结果文本（确定性；落对象库供 output_hash 引用）
_SYNTHETIC_RESULT_TEXT = (
    "error: 工具调用因崩溃未回填——恢复路径合成失败结果（synthetic/recovery）"
)


def synthesize_dangling_results(app: App, session: SessionContext) -> int:
    """悬空调用补合成（一次 L291 恢复路径；二次 §2.4 步 4 / §9.5 T5 步 2）。

    各 writer 自愈（拍板批次⑥①）：会话启动恢复流扫描**本 writer** 分片的
    4008/4009 配对态（重放折叠，阶段 0 分片小全量无感），悬空 4008
    （无同 call_id 4009 回指）按 seq 序逐个合成 4009：

    - call_id 回指悬空 4008（配对闭合）；payload synthetic=true
      reason=recovery + 工具载荷约定 {tool_name, is_error}；
    - 经 EWS checked 全管线（H3/PEP/W5 配对校验照走）落本分片；
    - 有补合成时随批落一笔 4007 自愈记录（payload 注悬空数）；
    - 幂等：补合成后全部 4008 均有回指，重跑零落账。

    返回补合成笔数。
    """
    calls = [
        event
        for event in app.query.events_of_type("4008", verify_chain=False)
        if event.writer_id == session.writer_id
    ]
    answered = {
        event.call_id
        for event in app.query.events_of_type("4009", verify_chain=False)
        if event.call_id
    }
    dangling = sorted(
        (event for event in calls if event.uuid_v7 not in answered),
        key=lambda event: event.seq,
    )
    if not dangling:
        return 0
    ref = app.ews.persist_content(
        _SYNTHETIC_RESULT_TEXT.encode("utf-8"), "text", session
    )
    for call in dangling:
        payload = call.payload if isinstance(call.payload, dict) else {}
        tool_name = str(payload.get("tool_name", "unknown"))
        app.ews.append_event_checked(
            EventDraft(
                event_type="4009",
                writer_id=session.writer_id,
                uuid_v7=str(uuid_utils.uuid7()),
                intent="tool:" + tool_name,
                output_kind="tool_result",
                call_id=call.uuid_v7,
                payload={
                    "tool_name": tool_name,
                    "is_error": True,
                    "synthetic": True,
                    "reason": "recovery",
                },
                output_hash=ref.hash,
            ),
            session,
        )
    app.ews.append_event_checked(
        EventDraft(
            event_type="4007",
            writer_id=session.writer_id,
            uuid_v7=str(uuid_utils.uuid7()),
            intent="dangling-result-recovery",
            payload={
                "writer_id": session.writer_id,
                "synthesized_results": len(dangling),
            },
        ),
        session,
    )
    return len(dangling)


@dataclass(frozen=True)
class RebuildReceipt:
    """丙-2 链断裂重建回执（表外 rebuild 命令机读面）。"""

    writer_id: str
    first_bad_line: int
    discarded_bytes: int
    surviving_events: int


def rebuild_chain(app: App, session: SessionContext, writer_id: str) -> RebuildReceipt:
    """中段损坏重建（丙-2；二次 §2.4 步 5 / §10"人工+重建件"）。

    人工触发（表外 CLI 子命令 rebuild，worker-request 先例）：

    1. 定位：重放定位首个不可验证完整行（prev_hash/seq 链校验同口径）；
       全链绿 → ValueError（零变异拒绝，fail-closed）；
    2. 截断：分片截断至可验证前缀（写侧修复）；
    3. 落 4007：载荷标注链断裂（首坏行下标）+ 弃置字节数——记录者为
       会话 writer（H3；torn_tail 先例），受波及 writer 记入 payload；
    4. 重建投影：截断后链须全绿（前缀逐行已验，fail-closed 复核）；
    5. 对象库交叉验证：幸存事件的 output_hash 引用逐一回读对象库
       （缺对象/内容不符 → ValueError，fail-closed）。

    快照过期由 F1 恢复校验自动丢弃（§2.3 恢复校验不满足即 4002 纯重放）。
    """
    if writer_id not in app.event_store.writer_ids():
        msg = f"分片不存在: {writer_id}"
        raise ValueError(msg)
    first_bad_line = app.replay.locate_first_unverifiable_line(writer_id)
    if first_bad_line is None:
        msg = f"{writer_id} 链全绿——拒绝重建（零变异，fail-closed）"
        raise ValueError(msg)
    discarded_bytes = app.event_store.truncate_from_line(writer_id, first_bad_line)
    if app.replay.locate_first_unverifiable_line(writer_id) is not None:
        msg = f"{writer_id} 截断后链仍有断裂——中止（不可达防御，fail-closed）"
        raise ValueError(msg)
    surviving = list(app.event_store.read_shard(writer_id))
    app.ews.append_event_checked(
        EventDraft(
            event_type="4007",
            writer_id=session.writer_id,
            uuid_v7=str(uuid_utils.uuid7()),
            intent="chain-break-rebuild",
            payload={
                "writer_id": writer_id,
                "first_bad_line": first_bad_line,
                "discarded_bytes": discarded_bytes,
            },
        ),
        session,
    )
    missing = [
        event.uuid_v7
        for event in surviving
        if event.output_hash is not None
        and not _object_resolves(app, event.output_hash)
    ]
    if missing:
        msg = (
            f"{writer_id} 重建后对象库交叉验证失败：幸存事件引用缺对象/内容不符"
            f"（{', '.join(missing[:5])}{'…' if len(missing) > 5 else ''}）"
            f"——fail-closed"
        )
        raise ValueError(msg)
    return RebuildReceipt(
        writer_id=writer_id,
        first_bad_line=first_bad_line,
        discarded_bytes=discarded_bytes,
        surviving_events=len(surviving),
    )


def _object_resolves(app: App, hash_value: str) -> bool:
    """output_hash 引用回读对象库（text/binary 两根逐一试）：可解析且
    内容与 hash 相符 → True（对象库交叉验证单元，丙-2 步 5）。"""
    for kind in ("text", "binary"):
        try:
            app.content_store.get(ContentRef(hash=hash_value, kind=kind))
        except (FileNotFoundError, ValueError):
            continue
        return True
    return False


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


#: id_conflict 裁决申请的 payload kind 标记（3002 内区分裁决申请与常规待批）。
_ID_CONFLICT_RESOLUTION_KIND = "id_conflict_resolution"


def resolve_id_conflict(
    app: App,
    session: SessionContext,
    conflict_uuid: str,
    chosen_writer_id: str,
    chosen_seq: int,
    *,
    note: str | None = None,
) -> ApprovalRef:
    """S9 id_conflict 人工裁决回填闭环（二次 §10：人工裁决队列消费后经审批流回填）。

    裁决=为冲突 uuid 选定正本副本（fail-closed 全副本退出的反向人工选边）：
    - 落 3002 `approval_required`（待批申请，payload kind=id_conflict_resolution
      载裁决方案：冲突 uuid+案内副本快照+chosen 坐标），复用 grant_approval 落
      3003 `approval_granted` 成对——单用户场景裁决即批准，审批流账面完整可读；
    - 回填生效=重放消费（ReplayService：已批准裁决的 chosen 副本回填入流，
      其余副本照旧退出；IdConflict finding 照报——冲突事实留痕）；
    - fail-closed：冲突须在案（账上 3005 同 uuid）、chosen 坐标须为案内副本、
      同冲突仅裁一次（重复裁决 ValueError，不落任何事件）。
    """
    conflict_payload: dict | None = None
    already_resolved = False
    for writer_id in app.event_store.writer_ids():
        for event in app.event_store.read_shard(writer_id):
            payload = event.payload
            if not isinstance(payload, dict):
                continue
            if event.event_type == "3005" and payload.get("uuid_v7") == conflict_uuid:
                conflict_payload = payload
            if (
                event.event_type == "3002"
                and payload.get("kind") == _ID_CONFLICT_RESOLUTION_KIND
                and payload.get("uuid_v7") == conflict_uuid
            ):
                already_resolved = True
    if conflict_payload is None:
        msg = f"id_conflict {conflict_uuid!r} 不在案（账上无对应 3005，fail-closed）"
        raise ValueError(msg)
    if already_resolved:
        msg = f"id_conflict {conflict_uuid!r} 已有裁决在案（同冲突仅裁一次）"
        raise ValueError(msg)
    copies = conflict_payload.get("copies")
    in_copies = (
        isinstance(copies, list)
        and isinstance(chosen_seq, int)
        and any(
            isinstance(copy, dict)
            and copy.get("writer_id") == chosen_writer_id
            and copy.get("seq") == chosen_seq
            for copy in copies
        )
    )
    if not in_copies:
        msg = (
            f"chosen 副本 ({chosen_writer_id!r}, {chosen_seq!r}) 不在冲突案内副本集"
            f"（fail-closed，选边必须是 3005 payload.copies 内坐标）"
        )
        raise ValueError(msg)
    receipt = app.ews.append_event_audit(
        "3002",
        {
            "kind": _ID_CONFLICT_RESOLUTION_KIND,
            "event_uuid_v7": conflict_uuid,
            "uuid_v7": conflict_uuid,
            "chosen_writer_id": chosen_writer_id,
            "chosen_seq": chosen_seq,
            "copies": copies,
            "note": note if note is not None else "",
        },
        session,
    )
    if not receipt.affected_event_ids:
        msg = "3002 裁决申请落账失败（Receipt 无受影响事件）"
        raise ValueError(msg)
    return grant_approval(app, session, receipt.affected_event_ids[0], approved=True)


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


def suspended_draft_writer(app: App, required_uuid: str) -> str:
    """恢复前置（只读）：读 3002 挂起快照的 writer_id（CLI resume 二次装配用）。

    fail-closed：3002 不在案/无 suspended_draft 快照（批次⑤a 前的 3002、
    id_conflict_resolution 裁决 3002）→ ValueError 不可恢复。
    """
    required = find_event(app, required_uuid)
    if required is None or required.event_type != "3002":
        msg = f"未找到 approval_required 事件 {required_uuid!r}（fail-closed）"
        raise ValueError(msg)
    snapshot = required.payload.get("suspended_draft")
    writer_id = snapshot.get("writer_id") if isinstance(snapshot, dict) else None
    if not isinstance(writer_id, str):
        msg = f"3002 {required_uuid!r} 无 draft 快照，不可恢复（fail-closed）"
        raise ValueError(msg)
    return writer_id


def resume_suspended(
    app: App, session: SessionContext, required_uuid: str
) -> Receipt:
    """批次⑤a：挂起事件恢复（P24 消费面；三次图 11-1"中断等待 3003/3013"
    的批准后出口）——grant_approval docstring"调用方重建原 EventDraft
    （同 uuid）带 ref 走 checked 重提交"的 CLI 侧承载。

    - 快照重建：3002 payload.suspended_draft（批次⑤a 起写入）→
      EventDraft 同 uuid 重建 + ApprovalRef(required=3002, granted=3003)；
    - 前置 fail-closed：3002 在案∧快照在案∧快照 writer 与会话绑定一致
      （H3）∧已批准（配对 3003）∧未否决（无 3013）；
    - 一次性消费由 grant_lookup 承担（架构 8.3）：重放落盘后同 ref
      复用判无效——重复 resume 走 PEP deny(invalid-approval-ref)。
    """
    required = find_event(app, required_uuid)
    if required is None or required.event_type != "3002":
        msg = f"未找到 approval_required 事件 {required_uuid!r}（fail-closed）"
        raise ValueError(msg)
    snapshot = required.payload.get("suspended_draft")
    if not isinstance(snapshot, dict):
        msg = f"3002 {required_uuid!r} 无 draft 快照，不可恢复（fail-closed）"
        raise ValueError(msg)
    draft = EventDraft.model_validate(snapshot)
    if draft.writer_id != session.writer_id:
        msg = (
            f"快照 writer {draft.writer_id!r} 与会话注册 "
            f"{session.writer_id!r} 不符（架构 v5.1.3 H3 writer 绑定）"
        )
        raise ValueError(msg)
    denied = [
        event
        for event in app.query.events_of_type("3013")
        if event.payload.get("approval_required_uuid") == required_uuid
    ]
    if denied:
        msg = f"{required_uuid!r} 已被否决（3013 在案），不可恢复"
        raise ValueError(msg)
    granted = [
        event
        for event in app.query.events_of_type("3003")
        if event.payload.get("approval_required_uuid") == required_uuid
    ]
    if not granted:
        msg = f"{required_uuid!r} 未批准（无配对 3003，先 approve 再 resume）"
        raise ValueError(msg)
    ref = ApprovalRef(
        required_id=required_uuid,
        granted_id=granted[-1].uuid_v7,
    )
    replay_draft = draft.model_copy(update={"approval_ref": ref})
    return app.ews.append(replay_draft, session)


def admit_message(app: App, session: SessionContext, message: str) -> str:
    """批次⑤b 对话流①准入：输入归属路由判定（0001，评审 §3 0001 行）。

    - 键=消息 sha256 前 16 hex（确定性；阶段 0 fnmatch 键形态由调用方
      约定——DM-07 挂位：规则 DSL 触发后按新协议定义，不臆造）；
    - 规则=空表+default=装配 writer（H-H2 阶段 0 自路由）；
    - 返回目标 writer：阶段 0 仅账面（自路由=当前会话 writer），不转发；
      「自动生产者完整收口随输入面批次」（四次矩阵 router 行）的
      生产调用面即此——Router.decide 自此有生产触发源。
    """
    if not message:
        msg = "对话流消息不得为空（fail-closed）"
        raise ValueError(msg)
    key = sha256_hex(message.encode("utf-8"))[:16]
    return app.router.decide(key, session)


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


# --- 定时任务计划（批次 G-G2；批次 G-G3 升号 R-7/D32：0998 收录 → 0006/0007/0008 三词位）---

#: 计划数上限（治理面：AI 可自主创建，防无限膨胀——D32 实施注记）
MAX_SCHEDULE_PLANS = 100

#: 逐分钟找 cron 匹配的上限（防"2 月 30 日"类永不匹配表达式死循环；一年余量）
_CRON_SCAN_LIMIT_MINUTES = 366 * 24 * 60


@dataclass(frozen=True)
class SchedulePlan:
    """定时任务计划（三词位流上每计划最新态的解析形）。"""

    name: str
    writer_id: str
    trigger: dict[str, JSONValue]
    budget: int | None
    model: str | None
    cancelled: bool
    last_run_ms: int | None
    note: str | None


def _parse_cron_field(field: str, lo: int, hi: int) -> set[int]:
    """cron 单字段解析（* , - / 四语法；Vixie 语义；坏字段抛 ValueError）。"""
    values: set[int] = set()
    for part in field.split(","):
        step = 1
        if "/" in part:
            part, step_text = part.split("/", 1)
            step = int(step_text)
            if step <= 0:
                msg = f"cron 步长须为正: {field!r}"
                raise ValueError(msg)
        if part == "*":
            start, end = lo, hi
        elif "-" in part:
            a, b = part.split("-", 1)
            start, end = int(a), int(b)
        else:
            start = int(part)
            end = hi if step != 1 else start
        if not (lo <= start <= hi and lo <= end <= hi):
            msg = f"cron 字段越界: {field!r}（合法 {lo}-{hi}）"
            raise ValueError(msg)
        values.update(range(start, end + 1, step))
    if not values:
        msg = f"cron 字段空集: {field!r}"
        raise ValueError(msg)
    return values


def cron_matches(expr: str, moment: "datetime") -> bool:
    """五字段 cron（分 时 日 月 周）匹配判定；日/周均受限时 POSIX OR 语义。"""
    fields = expr.split()
    if len(fields) != 5:
        msg = f"cron 表达式须五字段（分 时 日 月 周）: {expr!r}"
        raise ValueError(msg)
    minute_f, hour_f, dom_f, month_f, dow_f = fields
    if moment.minute not in _parse_cron_field(minute_f, 0, 59):
        return False
    if moment.hour not in _parse_cron_field(hour_f, 0, 23):
        return False
    if moment.month not in _parse_cron_field(month_f, 1, 12):
        return False
    dom_ok = moment.day in _parse_cron_field(dom_f, 1, 31)
    # cron 周日=0；Python Monday=0 → (weekday+1)%7 换算
    dow_ok = (moment.weekday() + 1) % 7 in _parse_cron_field(dow_f, 0, 6)
    if dom_f != "*" and dow_f != "*":
        return dom_ok or dow_ok
    return dom_ok and dow_ok


def cron_next_match_ms(expr: str, after_ms: int) -> int | None:
    """after_ms 之后第一个匹配时刻（毫秒时间戳；本地时；上限内无匹配返回 None）。"""
    start = (
        datetime.fromtimestamp(after_ms / 1000)
        .replace(second=0, microsecond=0)
        + timedelta(minutes=1)
    )
    for i in range(_CRON_SCAN_LIMIT_MINUTES):
        moment = start + timedelta(minutes=i)
        if cron_matches(expr, moment):
            return int(moment.timestamp() * 1000)
    return None


def _check_schedule_writer(writer_id: str) -> None:
    """计划目标 writer 白名单（拉起侧 PEP/PDP 仍会拦非法 writer，此处 fail-fast）。"""
    if writer_id in (DEFAULT_WRITER, "intermediary") or writer_id.startswith("worker-"):
        return
    msg = f"计划 writer {writer_id!r} 不在会话白名单（main/intermediary/worker-*）"
    raise ValueError(msg)


def _validate_schedule_trigger(trigger: dict[str, JSONValue]) -> None:
    """触发式校验：interval（正分钟数）或 cron（五字段可解析）。"""
    kind = trigger.get("kind")
    if kind == "interval":
        minutes = trigger.get("interval_minutes")
        if not isinstance(minutes, int) or minutes <= 0:
            msg = "interval 触发式须带正整数 interval_minutes"
            raise ValueError(msg)
    elif kind == "cron":
        expr = trigger.get("expr")
        if not isinstance(expr, str):
            msg = "cron 触发式须带字符串 expr"
            raise ValueError(msg)
        for moment in (
            datetime(2026, 1, 1, 0, 0),
            datetime(2026, 6, 15, 12, 30),
        ):
            cron_matches(expr, moment)
    else:
        msg = f"未知触发式 kind: {kind!r}（interval|cron）"
        raise ValueError(msg)


def scan_schedule_plans(app: App) -> dict[str, SchedulePlan]:
    """扫三词位流（0006 收录/0007 取消/0008 触发游标）归并取每计划最新态。

    三流按事件全序（hlc）归并：0006 建基态、0008 更 last_run_ms、0007 标取消；
    append-only 后写覆盖先写；坏记录（name 非法/前序缺失）跳过。
    历史 0998 `schedule/` 键位收录不再读取（升号 R-7：历史账按 3999 留痕无损
    解读；生产零数据无需迁移）。
    """
    entries: list[tuple[str, str, dict[str, JSONValue]]] = []
    for code in ("0006", "0007", "0008"):
        for event in app.query.events_of_type(code):
            payload = event.payload if isinstance(event.payload, dict) else {}
            entries.append((event.hlc, code, payload))
    entries.sort(key=lambda item: item[0])
    plans: dict[str, SchedulePlan] = {}
    for _, code, payload in entries:
        name = payload.get("name")
        if not isinstance(name, str) or not name or "/" in name:
            continue
        if code == "0006":
            trigger = payload.get("trigger")
            budget = payload.get("budget")
            writer_id = payload.get("writer_id")
            plans[name] = SchedulePlan(
                name=name,
                writer_id=writer_id if isinstance(writer_id, str) else DEFAULT_WRITER,
                trigger=trigger if isinstance(trigger, dict) else {},
                budget=budget if isinstance(budget, int) else None,
                model=payload.get("model") if isinstance(payload.get("model"), str) else None,
                cancelled=False,
                last_run_ms=None,
                note=payload.get("note") if isinstance(payload.get("note"), str) else None,
            )
        elif code == "0007":
            plan = plans.get(name)
            if plan is None:
                continue
            note = payload.get("note")
            plans[name] = replace(
                plan,
                cancelled=True,
                note=note if isinstance(note, str) else plan.note,
            )
        else:  # "0008"
            plan = plans.get(name)
            if plan is None:
                continue
            last_run = payload.get("last_run_ms")
            plans[name] = replace(
                plan,
                last_run_ms=last_run if isinstance(last_run, int) else plan.last_run_ms,
            )
    return plans


def plan_due(plan: SchedulePlan, now_ms: int) -> bool:
    """到期判定：interval=距 last_run 超过间隔（无 last_run 即到期）；
    cron=last_run 之后存在匹配时刻且已到达（错过合并为一次触发）。"""
    kind = plan.trigger.get("kind")
    if kind == "interval":
        minutes = plan.trigger.get("interval_minutes")
        if not isinstance(minutes, int) or minutes <= 0:
            return False
        if plan.last_run_ms is None:
            return True
        return now_ms - plan.last_run_ms >= minutes * 60_000
    if kind == "cron":
        expr = plan.trigger.get("expr")
        if not isinstance(expr, str):
            return False
        base_ms = plan.last_run_ms if plan.last_run_ms is not None else now_ms - 60_000
        next_ms = cron_next_match_ms(expr, base_ms)
        return next_ms is not None and next_ms <= now_ms
    return False


def schedule_create(app: App, session: SessionContext, args: dict[str, JSONValue]) -> str:
    """工具语义：创建/更新定时任务计划（0006 收录；计划 writer 默认创建者自身）。"""
    name = args.get("name")
    if not isinstance(name, str) or not name or "/" in name:
        msg = "schedule_create 须带非空 name（不含 /）"
        raise ValueError(msg)
    existing = scan_schedule_plans(app)
    active = sum(1 for plan in existing.values() if not plan.cancelled)
    if name not in existing and active >= MAX_SCHEDULE_PLANS:
        msg = f"计划数已达上限 {MAX_SCHEDULE_PLANS}（治理面：先取消再创建）"
        raise ValueError(msg)
    writer_id = args.get("writer_id")
    if not isinstance(writer_id, str) or not writer_id:
        writer_id = session.writer_id
    _check_schedule_writer(writer_id)
    trigger = args.get("trigger")
    if not isinstance(trigger, dict):
        msg = "schedule_create 须带 trigger 对象（{kind: interval|cron, ...}）"
        raise ValueError(msg)
    _validate_schedule_trigger(trigger)
    budget = args.get("budget")
    model = args.get("model")
    note = args.get("note")
    app.ews.append_event_audit(
        "0006",
        {
            "name": name,
            "trigger": trigger,
            "writer_id": writer_id,
            "budget": budget if isinstance(budget, int) else None,
            "model": model if isinstance(model, str) else None,
            "note": note if isinstance(note, str) else None,
            "first_writer": session.writer_id,
        },
        session,
    )
    trigger_text = json.dumps(trigger, ensure_ascii=False)
    return f"created schedule/{name}（writer={writer_id}，trigger={trigger_text}）"


def schedule_cancel(app: App, session: SessionContext, args: dict[str, JSONValue]) -> str:
    """工具语义：取消计划（0007 落账；已是取消态幂等不落）。"""
    name = args.get("name")
    if not isinstance(name, str) or not name:
        msg = "schedule_cancel 须带 name"
        raise ValueError(msg)
    plan = scan_schedule_plans(app).get(name)
    if plan is None:
        msg = f"计划 {name!r} 不存在（先 schedule_create）"
        raise ValueError(msg)
    if plan.cancelled:
        return f"schedule/{name} 已是取消态（幂等）"
    note = args.get("note")
    app.ews.append_event_audit(
        "0007",
        {
            "name": name,
            "note": note if isinstance(note, str) else None,
            "first_writer": session.writer_id,
        },
        session,
    )
    return f"cancelled schedule/{plan.name}"


def schedule_list(
    app: App, session: SessionContext, args: dict[str, JSONValue]
) -> str:
    """工具语义：只读列当前计划清单（含取消态标记）。"""
    plans = scan_schedule_plans(app)
    if not plans:
        return "（无定时任务计划）"
    lines = []
    for plan in sorted(plans.values(), key=lambda p: p.name):
        state = "已取消" if plan.cancelled else "生效中"
        last_run = "未运行" if plan.last_run_ms is None else f"last_run={plan.last_run_ms}"
        lines.append(
            f"schedule/{plan.name}: writer={plan.writer_id} trigger="
            f"{json.dumps(plan.trigger, ensure_ascii=False)} [{state}] {last_run}"
        )
    return "\n".join(lines)


def mark_schedule_run(
    app: App, session: SessionContext, plan: SchedulePlan, now_ms: int
) -> str:
    """tick 侧记录触发（0008 游标；先拉起后记——重复优于丢失）。"""
    receipt = app.ews.append_event_audit(
        "0008",
        {
            "name": plan.name,
            "writer_id": plan.writer_id,
            "last_run_ms": now_ms,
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
