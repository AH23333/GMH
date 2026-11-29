"""L6 接入层 CLI（蓝图 §3 integration/cli.py；v0.12 迁移点承接，v0.18 切片 A，F4=D5 命令面）。

D5 命令面（二次 §7.2 全映射）：

- 运行面（不产事件）：init / assemble / run / commit / status / replay；
- 人工语义事件入口：approve / deny（3003/3013）、override（2005）、inject（4018）、
  anchor（4019）、grant / revoke（3011/3012）、promote / demote（3007/3008）、
  freeze / unfreeze（3009/3010）、config set（无词位→0998 收录→升号链）；
- 只读观测面（不产事件）：signals / trace / audit（D16 拉取式；provenance 下钻）；
- worker-request：worker 写请求通道（四次开放项 3 裁决=CLI 子命令一次性进程；
  stdin/--draft-file draft JSON → D1 会话锁 → EWS checked 全管线 → stdout
  Receipt JSON；4003-4006 中介会话 checked 路径的物理承载，二次 §7.2 L441）；
- append 墓碑：D5 裁定——unit/batch 四词（4003-4006）CLI 直落白名单移除
  （迁移中介会话 checked 路径），2005 走 override 专属命令；任何 append 调用
  fail-closed 报错（保留显式错误面而非 argparse 无声 invalid choice）。

零业务语义：装配与落账语义全在 bootstrap.py 与各层服务，本文件只做参数解包、
调用与输出渲染（蓝图 §3"main.py 仅 argparse 转发"的承接位）。
"""

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path

import uuid_utils

from harness.bootstrap import (
    DEFAULT_WRITER,
    App,
    PolicyRejected,
    admit_message,
    bootstrap,
    commit_and_record,
    config_set,
    detect_approval_gaps,
    grant_approval,
    init_repo,
    make_orchestrator,
    mark_anchor,
    mark_schedule_run,
    new_session,
    override_decision,
    plan_due,
    rebuild_chain,
    record_replay_findings,
    recover_torn_tails,
    resume_suspended,
    scan_schedule_plans,
    schedule_cancel,
    schedule_create,
    schedule_list,
    suspended_draft_writer,
    synthesize_dangling_results,
    unfreeze_writer,
    user_inject,
)
from harness.product.audit_browser import AuditBrowser
from harness.product.receipt_renderer import ReceiptRenderer
from harness.protocol.canonical import JSONValue
from harness.protocol.event import EventDraft
from harness.protocol.receipt import Receipt
from harness.protocol.refs import ContentRef
from harness.runtime.factory import make_agent_runtime
from harness.runtime.session_runtime import SessionBusyError, SessionRuntime
from harness.runtime.tool_dispatcher import Tool
from harness.session import SLIDER_LEVELS

VERSION = "0.1.0"

#: assemble 默认预算（与 BAILU smoke 先例一致，tools/bailu_smoke.py）
DEFAULT_ASSEMBLE_BUDGET = 10_000


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness", description="git-manage-harness")
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command")
    for name in ("init", "replay", "status", "signals"):
        cmd = sub.add_parser(name)
        cmd.add_argument("path", nargs="?", default=".")
    append = sub.add_parser(
        "append", help="（已移除·D5 裁定墓碑）CLI 直落白名单移除——四词迁中介会话"
    )
    append.add_argument("event_type")
    append.add_argument("path", nargs="?", default=".")
    append.add_argument("--intent", default=None)
    append.add_argument("--payload", default=None)
    assemble = sub.add_parser("assemble", help="手动装配（决策落 assemble_select，P1）")
    assemble.add_argument("path", nargs="?", default=".")
    assemble.add_argument("--budget", type=int, default=DEFAULT_ASSEMBLE_BUDGET, help="预算字符数")
    tick = sub.add_parser(
        "tick",
        help="定时拉起分派（读 0998 计划→到期判定→拉起 run；定时器在外 cron/任务计划）",
    )
    tick.add_argument("path", nargs="?", default=".")
    tick.add_argument(
        "--api-key", default=None, help="拉起 run 的 API key（或环境变量 BAILU_API_KEY）"
    )
    tick.add_argument(
        "--credentials",
        default=None,
        help="拉起 run 的仓库外凭据 JSON 文件（FileCredentialStore 形态）",
    )
    run = sub.add_parser(
        "run", help="跑一个 AgentLoop 回合（真调模型；凭据经参数/环境变量/仓库外文件）"
    )
    run.add_argument("path", nargs="?", default=".")
    run.add_argument("--budget", type=int, default=DEFAULT_ASSEMBLE_BUDGET, help="装配预算字符数")
    run.add_argument("--model", default=None, help="模型名（默认 bailu-2.7-free）")
    run.add_argument(
        "--writer",
        default=None,
        help="会话 writer 身份（默认 main；定时拉起多会话时指定，D1 锁按此互斥）",
    )
    run_mx = run.add_mutually_exclusive_group()
    run_mx.add_argument("--api-key", default=None, help="API key（或环境变量 BAILU_API_KEY）")
    run_mx.add_argument(
        "--credentials", default=None, help="仓库外凭据 JSON 文件（FileCredentialStore 形态）"
    )
    run.add_argument(
        "--slider",
        default=None,
        choices=SLIDER_LEVELS,
        help="P24 滑轨档位：gatekeeper=产线三结果词挂起 / manual=全量挂起（缺省 auto 关闸）",
    )
    msg_mx = run.add_mutually_exclusive_group()
    msg_mx.add_argument(
        "--message",
        default=None,
        help="对话流①用户消息（回合间到达，经装配 0002 引用入账——批次⑤b）",
    )
    msg_mx.add_argument(
        "--message-file",
        default=None,
        help="消息文件路径（与 --message 二选一；长文本入口）",
    )
    commit = sub.add_parser("commit", help="语义边界 commit（trailer 锚点 (seq, uuid_v7)，P14）")
    commit.add_argument("path", nargs="?", default=".")
    commit.add_argument("-m", "--message", default=None, help="commit 主题")
    for name, help_text, with_reject in (
        ("approve", "批准待批请求（3003，编排代落）", True),
        ("deny", "否决待批请求（3013，编排代落）", False),
    ):
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument("required_uuid", help="approval_required 事件的 uuid_v7")
        if with_reject:
            cmd.add_argument("--reject", action="store_true", help="否决而非批准")
        cmd.add_argument("path", nargs="?", default=".")
    override = sub.add_parser("override", help="用户覆盖判定（2005，编排代落）")
    override.add_argument("decision_ref", help="判定引用（被覆盖判定的回指）")
    override.add_argument("path", nargs="?", default=".")
    inject = sub.add_parser("inject", help="用户介入指令（4018，目标角色）")
    inject.add_argument("target_writer")
    inject.add_argument("instruction")
    inject.add_argument("path", nargs="?", default=".")
    anchor = sub.add_parser("anchor", help="手动锚点（4019，编排代落）")
    anchor.add_argument("note")
    anchor.add_argument("path", nargs="?", default=".")
    config = sub.add_parser("config", help="配置变更（无词位→0998 收录→升号链）")
    config.add_argument("key")
    config.add_argument("value")
    config.add_argument("path", nargs="?", default=".")
    grant = sub.add_parser("grant", help="授予（3011，编排代落）")
    grant.add_argument("target_writer")
    grant.add_argument("path", nargs="?", default=".")
    grant.add_argument(
        "--scope", action="append", required=True, help="file:/tools: 路径（可重复）"
    )
    grant.add_argument("--ref", required=True, help="批准引用（3003）")
    revoke = sub.add_parser("revoke", help="收回（3012，编排代落；终态证据经投影确认）")
    revoke.add_argument("target_writer")
    revoke.add_argument("path", nargs="?", default=".")
    revoke.add_argument("--evidence", required=True, help="终态证据 JSON 对象串")
    promote = sub.add_parser("promote", help="晋升（3007，编排代落）")
    promote.add_argument("target_writer")
    promote.add_argument("path", nargs="?", default=".")
    promote.add_argument("--ref", required=True, help="批准引用（3003）")
    demote = sub.add_parser("demote", help="降职（3008，编排代落）")
    demote.add_argument("target_writer")
    demote.add_argument("path", nargs="?", default=".")
    demote.add_argument("--ref", required=True, help="批准引用（3003）")
    freeze = sub.add_parser("freeze", help="冻结（3009，编排代落；快照入 payload）")
    freeze.add_argument("target_writer")
    freeze.add_argument("path", nargs="?", default=".")
    freeze.add_argument("--reason", required=True)
    freeze.add_argument(
        "--snapshot",
        default=None,
        help="置空快照 JSON 对象串（缺省自域表派生目标主体域段快照）",
    )
    unfreeze = sub.add_parser("unfreeze", help="解冻（3010，只认用户侧批准；快照自 3009 账上回填）")
    unfreeze.add_argument("target_writer")
    unfreeze.add_argument("path", nargs="?", default=".")
    unfreeze.add_argument("--ref", required=True, help="用户侧批准引用")
    trace = sub.add_parser("trace", help="信号下钻（provenance → 事件依据集，只读）")
    trace.add_argument("signal_id")
    trace.add_argument("path", nargs="?", default=".")
    audit = sub.add_parser("audit", help="审计浏览（全序键列+过滤，只读）")
    audit.add_argument("path", nargs="?", default=".")
    audit.add_argument("--type", default=None, help="事件类型过滤")
    audit.add_argument("--writer", default=None, help="writer 过滤")
    audit.add_argument("--reason-code", default=None, help="reason_code 过滤")
    audit.add_argument("--decision-source", default=None, help="decision_source 过滤")
    audit.add_argument("--limit", type=int, default=None)
    worker_request = sub.add_parser(
        "worker-request",
        help="worker 写请求通道（stdin/file draft JSON→EWS checked→stdout Receipt JSON）",
    )
    worker_request.add_argument("writer_id", help="worker writer 标识（如 worker-w1）")
    worker_request.add_argument("path", nargs="?", default=".")
    worker_request.add_argument(
        "--draft-file", default=None, help="draft JSON 文件路径（缺省读 stdin）"
    )
    worker_request.add_argument(
        "--slider",
        default=None,
        choices=SLIDER_LEVELS,
        help="P24 滑轨档位：gatekeeper=产线三结果词挂起 / manual=全量挂起（缺省 auto 关闸）",
    )
    resume = sub.add_parser(
        "resume",
        help="恢复已批准的挂起事件（3002 suspended_draft 快照重建带 ref 重放；批次⑤a）",
    )
    resume.add_argument("required_uuid", help="3002 approval_required 事件 uuid_v7")
    resume.add_argument("path", nargs="?", default=".")
    rebuild = sub.add_parser(
        "rebuild",
        help="中段损坏链重建（丙-2：定位断裂→截断至可验证前缀→4007→对象库交叉验证；人工触发）",
    )
    rebuild.add_argument("target_writer", help="受波及分片 writer_id")
    rebuild.add_argument("path", nargs="?", default=".")
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        return _dispatch(args)
    except FileNotFoundError as err:
        print(f"harness: {err}", file=sys.stderr)
        return 2
    except ValueError as err:
        print(f"harness: {err}", file=sys.stderr)
        return 2
    except SessionBusyError as err:
        print(f"harness: {err}", file=sys.stderr)
        return 2
    except PolicyRejected as err:
        print(f"harness: {err}", file=sys.stderr)
        return 2
    return 0


def _dispatch(args: argparse.Namespace) -> int:
    """命令路由（一处收口，便于对读 D5 表）。"""
    command = args.command
    if command == "init":
        return _cmd_init(args.path)
    if command == "replay":
        return _cmd_replay(args.path)
    if command == "status":
        return _cmd_status(args.path)
    if command == "append":
        return _cmd_append_tombstone(args.event_type)
    if command == "assemble":
        return _cmd_assemble(args.path, args.budget)
    if command == "run":
        return _cmd_run(
            args.path, args.budget, args.model, args.api_key, args.credentials, args.writer,
            args.slider, args.message, args.message_file,
        )
    if command == "commit":
        return _cmd_commit(args.path, args.message)
    if command in ("approve", "deny"):
        reject = getattr(args, "reject", False) or command == "deny"
        return _cmd_approve(args.path, args.required_uuid, reject)
    if command == "override":
        return _cmd_override(args.path, args.decision_ref)
    if command == "inject":
        return _cmd_inject(args.path, args.target_writer, args.instruction)
    if command == "anchor":
        return _cmd_anchor(args.path, args.note)
    if command == "config":
        return _cmd_config(args.path, args.key, args.value)
    if command == "grant":
        return _cmd_grant(args.path, args.target_writer, args.scope, args.ref)
    if command == "revoke":
        return _cmd_revoke(args.path, args.target_writer, args.evidence)
    if command == "promote":
        return _cmd_role_change(args.path, args.target_writer, args.ref, promote=True)
    if command == "demote":
        return _cmd_role_change(args.path, args.target_writer, args.ref, promote=False)
    if command == "freeze":
        return _cmd_freeze(args.path, args.target_writer, args.reason, args.snapshot)
    if command == "unfreeze":
        return _cmd_unfreeze(args.path, args.target_writer, args.ref)
    if command == "signals":
        return _cmd_signals(args.path)
    if command == "trace":
        return _cmd_trace(args.path, args.signal_id)
    if command == "audit":
        return _cmd_audit(
            args.path, args.type, args.writer, args.reason_code,
            args.decision_source, args.limit,
        )
    if command == "worker-request":
        return _cmd_worker_request(
            args.path, args.writer_id, args.draft_file, args.slider
        )
    if command == "resume":
        return _cmd_resume(args.path, args.required_uuid)
    if command == "rebuild":
        return _cmd_rebuild(args.path, args.target_writer)
    if command == "tick":
        return _cmd_tick(args.path, args.api_key, args.credentials)
    return 0


def _cmd_init(path: str) -> int:
    root = init_repo(path)
    print(f"已初始化: {root}")
    print("  events/  objects/  cas/  views/  policies/permissions.json  rules/secrets.json")
    return 0


def _cmd_replay(path: str) -> int:
    app = bootstrap(path)
    session = new_session(app)
    recovered = recover_torn_tails(app, session)
    if recovered:
        print(f"D1 恢复: 截断撕裂尾共 {recovered} 字节（torn_tail_recovered 已落盘）")
    synthesized = synthesize_dangling_results(app, session)
    if synthesized:
        print(f"悬空调用补合成: {synthesized} 笔 4009（synthetic/recovery，随批 4007 已落盘）")
    result = record_replay_findings(app, session)
    print(f"事件总数（全序去重后）: {len(result.events)}")
    print(f"安全去重 duplicate_detected: {len(result.duplicates)}")
    print(f"内容冲突 id_conflict（全副本退出事件流）: {len(result.id_conflicts)}")
    print(f"链断裂 chain_breaks: {len(result.chain_breaks)}")
    print(f"撕裂尾 torn_tails: {len(result.torn_tails)}")
    for conflict in result.id_conflicts:
        writers = ", ".join(f"{c.writer_id}#{c.seq}" for c in conflict.copies)
        print(f"  id_conflict {conflict.uuid_v7}: {writers}")
    for brk in result.chain_breaks:
        print(f"  chain_break {brk.writer_id}#{brk.seq} ({brk.kind})")
    return 0


def _cmd_status(path: str) -> int:
    app = bootstrap(path)
    writers = app.event_store.writer_ids()
    if not writers:
        print("空仓库（无事件分片）")
        return 0
    for writer_id in writers:
        events = list(app.event_store.read_shard(writer_id))
        torn = app.event_store.torn_tail_bytes(writer_id)
        torn_note = f"  [撕裂尾 {torn} 字节]" if torn else ""
        next_seq = app.event_store.next_seq(writer_id)
        print(f"{writer_id}: {len(events)} 事件, next_seq={next_seq}{torn_note}")
    gaps = detect_approval_gaps(app)
    if gaps:
        print(f"批准后崩溃缺口（D3，待人工裁决）: {len(gaps)}")
        for gap in gaps:
            print(f"  granted {gap.granted_id} (required {gap.required_id}, actor {gap.actor})")
    else:
        print("批准后崩溃缺口（D3）: 0")
    return 0


def _cmd_append_tombstone(event_type: str) -> int:
    """D5 裁定墓碑：CLI 直落白名单整体移除（四词迁中介会话 checked 路径；2005→override）。"""
    msg = (
        "D5 裁定：CLI 直落白名单已移除——unit/batch 四词（4003-4006）迁移"
        f"中介会话 checked 路径，2005 用户覆盖走 override 命令；{event_type!r} 不可经 append 直落"
    )
    raise ValueError(msg)


def _cmd_assemble(path: str, budget: int) -> int:
    app = bootstrap(path)
    session = new_session(app)
    result = app.assemble.assemble(budget, session)
    print(f"input_hash: {result.input_hash}")
    print(f"selected: {len(result.selected_uuids)}")
    print(f"estimated: {result.estimated_chars}")
    return 0


def _schedule_tools(app: App) -> dict[str, Tool]:
    """run 会话可调的定时任务工具三件（批次 G-G2；AI 经工具创建/取消/查询计划）。"""
    return {
        "schedule_create": lambda args, session: schedule_create(app, args, session),
        "schedule_cancel": lambda args, session: schedule_cancel(app, args, session),
        "schedule_list": lambda args, session: schedule_list(app, args, session),
    }


def _cmd_run(
    path: str,
    budget: int,
    model_name: str | None,
    api_key: str | None,
    credentials: str | None,
    writer: str | None = None,
    slider: str | None = None,
    message: str | None = None,
    message_file: str | None = None,
) -> int:
    if message is not None and message_file is not None:
        msg = "消息入口二选一：--message 或 --message-file"
        raise ValueError(msg)
    if message_file is not None:
        message = Path(message_file).read_text(encoding="utf-8")
    if message is not None and not message:
        msg = "对话流消息不得为空（fail-closed）"
        raise ValueError(msg)
    env_key = os.environ.get("BAILU_API_KEY") or None
    if credentials is not None:
        if api_key is not None or env_key:
            msg = "凭据入口二选一：--credentials 或 --api-key/环境变量 BAILU_API_KEY"
            raise ValueError(msg)
        if not Path(credentials).exists():
            msg = f"凭据文件不存在: {credentials}"
            raise ValueError(msg)
        credential_kwargs: dict[str, object] = {"credentials_file": Path(credentials)}
    elif api_key is not None:
        credential_kwargs = {"api_key": api_key}
    elif env_key:
        credential_kwargs = {"api_key": env_key}
    else:
        msg = "缺少凭据：--credentials <仓库外文件> 或 --api-key <key>（或环境变量 BAILU_API_KEY）"
        raise ValueError(msg)
    session_writer = writer if writer is not None else DEFAULT_WRITER
    app = bootstrap(path, writer_id=session_writer)
    lock = SessionRuntime(Path(path)).acquire(session_writer)
    try:
        if lock.takeover:
            takeover_session = new_session(app)
            app.ews.append_event_audit(
                "agent_restarted",
                {"writer_id": session_writer, "pid": os.getpid()},
                takeover_session,
            )
        session = new_session(app, slider=slider)
        synthesized = synthesize_dangling_results(app, session)
        if synthesized:
            print(
                f"悬空调用补合成: {synthesized} 笔 4009"
                "（synthetic/recovery，随批 4007 已落盘）",
                file=sys.stderr,
            )
        if message is not None:
            admit_message(app, session, message)  # 0001 路由判定（自路由）
        work_dir = Path(tempfile.mkdtemp(prefix="harness-run-"))
        factory_kwargs: dict[str, object] = {
            "work_dir": work_dir,
            "tools": _schedule_tools(app),
            **credential_kwargs,
        }
        if model_name is not None:
            factory_kwargs["model_name"] = model_name
        with make_agent_runtime(app, **factory_kwargs) as runtime:  # type: ignore[arg-type]
            outcome = runtime.loop.run_turn(budget, session, message=message)
    finally:
        lock.release()
    print(
        f"TurnOutcome: judgment={outcome.judgment_uuid}"
        f" tool_rounds={outcome.tool_rounds} denials={outcome.denials}"
    )
    judgments = app.query.events_of_type("0003")
    if judgments:
        final = judgments[-1]
        output_hash = final.output_hash
        assert output_hash is not None
        text = app.content_store.get(ContentRef(hash=output_hash, kind="text")).decode("utf-8")
        print(f"模型输出（{len(text)} 字符）:")
        print(text)
    return 0


def _cmd_tick(path: str, api_key: str | None, credentials: str | None) -> int:
    """定时拉起分派（批次 G-G2）：读 0998 计划→到期判定→逐计划拉起 run。

    定时器在外（cron/任务计划定时调本命令；harness 不引入 daemon——G1 哲学）；
    本命令幂等：无到期计划零动作零落账；拉起走 _cmd_run（凭据经参数/环境
    变量——外部 cron 行配 BAILU_API_KEY 或 --credentials；D1 锁互斥+takeover
    4020+PEP 全管线）；先拉起后记 last_run（重复触发优于丢失——拉起事件流
    本身在账可审）。
    """
    app = bootstrap(path)
    session = new_session(app)
    plans = scan_schedule_plans(app)
    now_ms = int(time.time() * 1000)
    due_count = 0
    for plan in sorted(plans.values(), key=lambda p: p.name):
        if plan.cancelled:
            continue
        try:
            due = plan_due(plan, now_ms)
        except ValueError as err:
            print(f"tick: 计划 {plan.name} 触发式非法，跳过: {err}", file=sys.stderr)
            continue
        if not due:
            continue
        due_count += 1
        budget = plan.budget if plan.budget is not None else DEFAULT_ASSEMBLE_BUDGET
        print(f"tick: 计划 {plan.name} 到期，拉起会话 {plan.writer_id}")
        try:
            _cmd_run(path, budget, plan.model, api_key, credentials, writer=plan.writer_id)
            mark_schedule_run(app, session, plan, now_ms)
            print(f"tick: 计划 {plan.name} 已拉起（last_run={now_ms}）")
        except (ValueError, SessionBusyError, PolicyRejected) as err:
            print(f"tick: 计划 {plan.name} 拉起失败: {err}", file=sys.stderr)
    if due_count == 0:
        print("tick: 无到期计划")
    return 0


def _cmd_commit(path: str, message: str | None) -> int:
    app = bootstrap(path)
    session = new_session(app)
    subject = message if message is not None else "语义边界 commit"
    receipt = commit_and_record(app, session, subject)
    if receipt is None:
        print("commit 拒绝（已落 commit_rejected）")
        return 1
    print(ReceiptRenderer.render_commit_receipt(receipt))
    return 0


def _cmd_approve(path: str, required_uuid: str, reject: bool) -> int:
    app = bootstrap(path)
    session = new_session(app)
    ref = grant_approval(app, session, required_uuid, approved=not reject)
    if ref is None:
        print(f"已否决 {required_uuid}（3013 approval_denied 已落盘）")
        return 0
    print(f"已批准 {required_uuid}")
    print(f"  approval_ref: required_id={ref.required_id} granted_id={ref.granted_id}")
    return 0


def _cmd_override(path: str, decision_ref: str) -> int:
    app = bootstrap(path)
    session = new_session(app)
    uuid = override_decision(app, session, decision_ref)
    print(f"已覆盖: {uuid}（2005 user_override → orchestrator 分片）")
    return 0


def _cmd_inject(path: str, target_writer: str, instruction: str) -> int:
    app = bootstrap(path)
    session = new_session(app)
    uuid = user_inject(app, session, target_writer, instruction)
    print(f"已介入: {uuid}（4018 user_inject → 目标 {target_writer}）")
    return 0


def _cmd_anchor(path: str, note: str) -> int:
    app = bootstrap(path)
    session = new_session(app)
    uuid = mark_anchor(app, session, note)
    print(f"已锚定: {uuid}（4019 anchor_marked → orchestrator 分片）")
    return 0


def _cmd_config(path: str, key: str, value: str) -> int:
    app = bootstrap(path)
    session = new_session(app)
    uuid = config_set(app, session, key, value)
    print(f"已收录: {uuid}（0998 misc_captured orig_type=config-set→升号链）")
    return 0


def _cmd_grant(path: str, target_writer: str, scope: list[str], ref: str) -> int:
    app = bootstrap(path)
    session = new_session(app)
    uuid = make_orchestrator(app, session).grant(target_writer, list(scope), ref)
    print(f"已授予: {uuid}（3011 permission_grant → _audit 分片）")
    return 0


def _cmd_revoke(path: str, target_writer: str, evidence_json: str) -> int:
    evidence = _parse_json_object(evidence_json, "--evidence")
    app = bootstrap(path)
    session = new_session(app)
    uuid = make_orchestrator(app, session).revoke(target_writer, evidence)
    print(f"已收回: {uuid}（3012 permission_revoke → _audit 分片）")
    return 0


def _cmd_role_change(path: str, target_writer: str, ref: str, *, promote: bool) -> int:
    app = bootstrap(path)
    session = new_session(app)
    orchestrator = make_orchestrator(app, session)
    if promote:
        uuid = orchestrator.promote(target_writer, ref)
        print(f"已晋升: {uuid}（3007 permission_promote → _audit 分片）")
    else:
        uuid = orchestrator.demote(target_writer, ref)
        print(f"已降职: {uuid}（3008 permission_demote → _audit 分片）")
    return 0


def _cmd_freeze(
    path: str, target_writer: str, reason: str, snapshot_json: str | None
) -> int:
    app = bootstrap(path)
    if snapshot_json is not None:
        snapshot = _parse_json_object(snapshot_json, "--snapshot")
    else:
        # 缺省快照=目标主体域段快照（评审 §2.1 3009：置空前快照入 payload，
        # 解冻回填依据）；域表无此主体行即拒（fail-closed：回填依据不可缺）。
        snapshot = app.pdp.segments_of(target_writer)
        if snapshot is None:
            msg = (
                f"目标 {target_writer!r} 不在域表（--snapshot 缺省派生失败，"
                "fail-closed：解冻回填依据不可缺）"
            )
            raise ValueError(msg)
    session = new_session(app)
    uuid = make_orchestrator(app, session).freeze(target_writer, snapshot, reason=reason)
    print(f"已冻结: {uuid}（3009 role_freeze → _audit 分片）")
    return 0


def _cmd_unfreeze(path: str, target_writer: str, ref: str) -> int:
    app = bootstrap(path)
    session = new_session(app)
    uuid = unfreeze_writer(app, session, target_writer, ref)
    print(f"已解冻: {uuid}（3010 role_unfreeze → _audit 分片；快照自 3009 账上回填）")
    return 0


def _cmd_signals(path: str) -> int:
    app = bootstrap(path)
    for signal in app.projector.signals():
        basis = "判定依据" if signal.verdict_basis else "纯运行态（不作判定依据）"
        handle = signal.provenance_handle if signal.provenance_handle else "—"
        value = json.dumps(signal.value, ensure_ascii=False, default=str)
        print(f"[{signal.layer}] {signal.signal_id} = {value}（{basis}；provenance={handle}）")
        if signal.note:
            print(f"    note: {signal.note}")
    return 0


def _cmd_trace(path: str, signal_id: str) -> int:
    app = bootstrap(path)
    match = next(
        (sig for sig in app.projector.signals() if sig.signal_id == signal_id), None
    )
    if match is None or match.provenance_handle is None:
        msg = f"未找到账本派生信号 {signal_id!r}"
        raise ValueError(msg)
    events = app.index.resolve_provenance(match.provenance_handle)
    print(f"{match.layer}/{match.signal_id}: {len(events)} 条事件依据")
    for event in events:
        print(f"  {event.writer_id}#{event.seq} {event.event_type} {event.uuid_v7}")
    return 0


def _cmd_audit(
    path: str,
    event_type: str | None,
    writer_id: str | None,
    reason_code: str | None,
    decision_source: str | None,
    limit: int | None,
) -> int:
    app = bootstrap(path)
    rows = AuditBrowser(app.query).rows(
        writer_id=writer_id,
        event_type=event_type,
        reason_code=reason_code,
        decision_source=decision_source,
        limit=limit,
    )
    if not rows:
        print("（无匹配事件）")
        return 0
    for row in rows:
        extras = ""
        if row.reason_code:
            extras += f" reason={row.reason_code}"
        if row.decision_source:
            extras += f" source={row.decision_source}"
        print(f"{row.key} {row.event_type} {row.uuid_v7} | {row.intent}{extras}")
    return 0


def _parse_json_object(raw: str, flag: str) -> dict[str, JSONValue]:
    """JSON 对象串 → dict（非对象/坏串 fail-closed）。"""
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        msg = f"{flag} 必须是 JSON 对象"
        raise ValueError(msg)
    return {str(key): value for key, value in parsed.items()}


def _new_uuid_v7() -> str:
    return str(uuid_utils.uuid7())


def _cmd_worker_request(
    path: str, writer_id: str, draft_file: str | None, slider: str | None = None
) -> int:
    """worker 写请求通道（四次开放项 3 裁决：CLI 子命令一次性进程）。

    流：draft JSON（stdin/--draft-file）→ writer 绑定校验 → D1 会话锁
    （takeover → 4020 编排代落）→ EWS.append checked 全管线 → stdout
    Receipt JSON（机读单行）+ stderr 人类行；PEP deny/坏 JSON/锁忙 → exit 2
    （fail-closed）。4003-4006 经此通道=中介会话 checked 路径的物理承载
    （二次 §7.2 L441；进程-文件归属红线：worker 零直接写权，写请求经
    主进程 EWS 单路——三次图 8-1、不变量 13）。
    """
    root = Path(path)
    raw = Path(draft_file).read_text(encoding="utf-8") if draft_file else sys.stdin.read()
    try:
        draft_obj = json.loads(raw)
    except json.JSONDecodeError as err:
        msg = f"坏 draft JSON: {err}"
        raise ValueError(msg) from None
    if not isinstance(draft_obj, dict):
        msg = "draft 必须为 JSON 对象"
        raise ValueError(msg)
    if draft_obj.get("writer_id", writer_id) != writer_id:
        msg = (
            f"draft.writer_id {draft_obj.get('writer_id')!r} 与会话 writer "
            f"{writer_id!r} 不符（writer-mismatch，PEP 绑定校验前置）"
        )
        raise ValueError(msg)
    draft_obj.setdefault("writer_id", writer_id)
    draft_obj.setdefault("uuid_v7", _new_uuid_v7())
    app = bootstrap(root, writer_id=writer_id)
    lock = SessionRuntime(root).acquire(writer_id)
    try:
        if lock.takeover:
            takeover_session = new_session(app)
            app.ews.append_event_audit(
                "agent_restarted",
                {"writer_id": writer_id, "pid": os.getpid()},
                takeover_session,
            )
        session = new_session(app, slider=slider)
        receipt: Receipt = app.ews.append(EventDraft.model_validate(draft_obj), session)
    finally:
        lock.release()
    print(json.dumps(receipt.model_dump(mode="json"), ensure_ascii=False))
    print(f"worker-request 已落账: {writer_id}", file=sys.stderr)
    return 0


def _cmd_resume(path: str, required_uuid: str) -> int:
    """恢复已批准的挂起事件（批次⑤a：P24 滑轨闸挂起消费面）。

    流：只读 bootstrap → suspended_draft_writer（快照 writer 二次装配）→
    D1 会话锁（takeover → 4020 编排代落）→ resume_suspended（快照重建 +
    配对 3003/3013 校验 + ApprovalRef 重放 checked 全管线）→ stdout
    Receipt JSON（机读单行）+ stderr 人类行；未批准/已否决/无快照/非
    3002/重复消费（grant_lookup 判 ref 已用）→ exit 2（fail-closed）。
    """
    root = Path(path)
    writer_id = suspended_draft_writer(bootstrap(root), required_uuid)
    app = bootstrap(root, writer_id=writer_id)
    lock = SessionRuntime(root).acquire(writer_id)
    try:
        if lock.takeover:
            takeover_session = new_session(app)
            app.ews.append_event_audit(
                "agent_restarted",
                {"writer_id": writer_id, "pid": os.getpid()},
                takeover_session,
            )
        session = new_session(app)
        receipt: Receipt = resume_suspended(app, session, required_uuid)
    finally:
        lock.release()
    print(json.dumps(receipt.model_dump(mode="json"), ensure_ascii=False))
    print(f"已恢复挂起事件: {required_uuid}（writer {writer_id}）", file=sys.stderr)
    return 0


def _cmd_rebuild(path: str, target_writer: str) -> int:
    """中段损坏链重建（丙-2；表外命令，人工触发——二次 §2.4 步 5 / §10）。

    流：定位首个不可验证行 → 截断至可验证前缀 → 4007（载荷标注链断裂
    +弃置字节）→ 截断后链复核 + 对象库交叉验证；链全绿 → ValueError
    exit 2（零变异拒绝，fail-closed）。记录者为会话 writer（H3）。
    """
    app = bootstrap(path)
    session = new_session(app)
    receipt = rebuild_chain(app, session, target_writer)
    print(
        f"链断裂重建: {target_writer} 自第 {receipt.first_bad_line} 行截断"
        f"（弃置 {receipt.discarded_bytes} 字节，幸存 {receipt.surviving_events} 事件，"
        f"chain_break_rebuild 已落盘）"
    )
    return 0
