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
from dataclasses import dataclass
from pathlib import Path

import uuid_utils

from harness.governance.pdp import RuleBasedPDP
from harness.governance.pep import PEP
from harness.protocol.canonical import JSONValue
from harness.protocol.event import EventDraft
from harness.session import SessionContext
from harness.substrate.clock import LocalHlc
from harness.substrate.content_store import FsContentStore
from harness.substrate.event_store import JsonlEventStore
from harness.substrate.redactor import RegexRedactor
from harness.substrate.view_store import FsViewStore
from harness.substrate.writer_registry import WriterRegistry, WriterSpec
from harness.versioning.event_write_service import EventWriteService
from harness.versioning.replay_service import ReplayResult, ReplayService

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
    writer_id: str


def init_repo(root: Path, *, writer_id: str = DEFAULT_WRITER) -> Path:
    """初始化被管理仓库：目录结构 + 策略/规则 starter（幂等，已存在不覆盖）。"""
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
    pep = PEP(pdp, registry)
    ews = EventWriteService(pep, event_store, content_store, view_store, clock, redactor)
    pep.bind_audit_sink(ews)  # 装配必经步（交接 §8）
    replay = ReplayService(event_store)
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
        writer_id=writer_id,
    )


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
                event_type="torn_tail_recovered",
                writer_id=session.writer_id,
                uuid_v7=str(uuid_utils.uuid7()),
                intent="d1-recovery",
                decision="allow",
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
        _payload_uuid(event) for event in result.events if event.event_type == "duplicate_detected"
    }
    recorded_3005 = {
        _payload_uuid(event) for event in result.events if event.event_type == "id_conflict"
    }
    for dup in result.duplicates:
        if dup.uuid_v7 in recorded_3004:
            continue
        app.ews.append_event_audit(
            "duplicate_detected",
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
            "id_conflict",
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
