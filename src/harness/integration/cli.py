"""L6 接入层 CLI（蓝图 §3 integration/cli.py；v0.12 迁移点承接，v0.18 切片 A）。

子命令：init / append / replay / assemble / commit（后续切片）/ approve / status /
worker-request（后续切片）。

零业务语义：装配与恢复/落盘语义全在 bootstrap.py 与各层服务，本文件只做
参数解包、调用与输出渲染（蓝图 §3"main.py 仅 argparse 转发"的承接位）。

append 接入策略（fail-closed）：CLI 只放行人工语义事件（生命周期 + 用户覆盖）；
审计事件（系统路径产生）、call_id 配对类（tool_call/tool_result/handoff）、
生成型事件（必须 GeneratedEvent 构造）、其余系统事件（如 assemble_select——P1
决策载体）一律拒绝，零落盘。此白名单属接入域策略，不进 protocol 词表。
"""

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

import uuid_utils

from harness.bootstrap import (
    bootstrap,
    commit_and_record,
    detect_approval_gaps,
    grant_approval,
    init_repo,
    new_session,
    record_replay_findings,
    recover_torn_tails,
)
from harness.protocol.canonical import JSONValue
from harness.protocol.event import EventDraft
from harness.protocol.refs import ContentRef
from harness.runtime.factory import make_agent_runtime

VERSION = "0.1.0"

#: CLI append 白名单：人工语义事件（接入域策略，非协议词表）
CLI_APPENDABLE_EVENT_TYPES: tuple[str, ...] = (
    "unit_opened",
    "unit_closed",
    "batch_started",
    "batch_closed",
    "user_override",
)

#: assemble 默认预算（与 BAILU smoke 先例一致，tools/bailu_smoke.py）
DEFAULT_ASSEMBLE_BUDGET = 10_000


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness", description="git-manage-harness")
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command")
    for name in ("init", "replay", "status"):
        cmd = sub.add_parser(name)
        cmd.add_argument("path", nargs="?", default=".")
    append = sub.add_parser("append", help="人工落一条生命周期/用户覆盖事件（checked 路径）")
    append.add_argument("event_type", help=f"{'/'.join(CLI_APPENDABLE_EVENT_TYPES)}")
    append.add_argument("path", nargs="?", default=".")
    append.add_argument("--intent", default="cli-append", help="事件 intent（默认 cli-append）")
    append.add_argument("--payload", default=None, help="payload JSON 对象串")
    assemble = sub.add_parser("assemble", help="手动装配（决策落 assemble_select，P1）")
    assemble.add_argument("path", nargs="?", default=".")
    assemble.add_argument("--budget", type=int, default=DEFAULT_ASSEMBLE_BUDGET, help="预算字符数")
    run = sub.add_parser(
        "run", help="跑一个 AgentLoop 回合（真调模型；凭据经参数/环境变量/仓库外文件）"
    )
    run.add_argument("path", nargs="?", default=".")
    run.add_argument("--budget", type=int, default=DEFAULT_ASSEMBLE_BUDGET, help="装配预算字符数")
    run.add_argument("--model", default=None, help="模型名（默认 bailu-2.7-free）")
    run_mx = run.add_mutually_exclusive_group()
    run_mx.add_argument("--api-key", default=None, help="API key（或环境变量 BAILU_API_KEY）")
    run_mx.add_argument(
        "--credentials", default=None, help="仓库外凭据 JSON 文件（FileCredentialStore 形态）"
    )
    commit = sub.add_parser("commit", help="语义边界 commit（trailer 锚点 (seq, uuid_v7)，P14）")
    commit.add_argument("path", nargs="?", default=".")
    commit.add_argument("-m", "--message", default=None, help="commit 主题")
    approve = sub.add_parser("approve", help="批准/否决待批请求（审批流）")
    approve.add_argument("required_uuid", help="approval_required 事件的 uuid_v7")
    approve.add_argument("--reject", action="store_true", help="否决而非批准")
    approve.add_argument("path", nargs="?", default=".")
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        if args.command == "init":
            return _cmd_init(args.path)
        if args.command == "replay":
            return _cmd_replay(args.path)
        if args.command == "status":
            return _cmd_status(args.path)
        if args.command == "append":
            return _cmd_append(args.path, args.event_type, args.intent, args.payload)
        if args.command == "assemble":
            return _cmd_assemble(args.path, args.budget)
        if args.command == "run":
            return _cmd_run(args.path, args.budget, args.model, args.api_key, args.credentials)
        if args.command == "commit":
            return _cmd_commit(args.path, args.message)
        if args.command == "approve":
            return _cmd_approve(args.path, args.required_uuid, args.reject)
    except FileNotFoundError as err:
        print(f"harness: {err}", file=sys.stderr)
        return 2
    except ValueError as err:
        print(f"harness: {err}", file=sys.stderr)
        return 2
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


def _cmd_append(path: str, event_type: str, intent: str, payload_json: str | None) -> int:
    if event_type not in CLI_APPENDABLE_EVENT_TYPES:
        msg = (
            f"append 只放行 {list(CLI_APPENDABLE_EVENT_TYPES)}（人工语义事件）；"
            f"{event_type!r} 由系统路径产生或不可手落"
        )
        raise ValueError(msg)
    payload: dict[str, JSONValue] | None = None
    if payload_json is not None:
        parsed = json.loads(payload_json)
        if not isinstance(parsed, dict):
            msg = "--payload 必须是 JSON 对象"
            raise ValueError(msg)
        payload = {str(key): value for key, value in parsed.items()}
    app = bootstrap(path)
    session = new_session(app)
    draft = EventDraft(
        event_type=event_type,
        writer_id=session.writer_id,
        uuid_v7=_new_uuid_v7(),
        intent=intent,
        decision="allow",
        payload=payload,
    )
    receipt = app.ews.append(draft, session)
    assert len(receipt.affected_event_ids) == 1
    print(f"已落盘 {event_type}: {receipt.affected_event_ids[0]}")
    return 0


def _cmd_assemble(path: str, budget: int) -> int:
    app = bootstrap(path)
    session = new_session(app)
    result = app.assemble.assemble(budget, session)
    print(f"input_hash: {result.input_hash}")
    print(f"selected: {len(result.selected_uuids)}")
    print(f"estimated: {result.estimated_chars}")
    return 0


def _cmd_run(
    path: str,
    budget: int,
    model_name: str | None,
    api_key: str | None,
    credentials: str | None,
) -> int:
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
    app = bootstrap(path)
    session = new_session(app)
    work_dir = Path(tempfile.mkdtemp(prefix="harness-run-"))
    factory_kwargs: dict[str, object] = {"work_dir": work_dir, **credential_kwargs}
    if model_name is not None:
        factory_kwargs["model_name"] = model_name
    with make_agent_runtime(app, **factory_kwargs) as runtime:  # type: ignore[arg-type]
        outcome = runtime.loop.run_turn(budget, session)
    print(
        f"TurnOutcome: judgment={outcome.judgment_uuid}"
        f" tool_rounds={outcome.tool_rounds} denials={outcome.denials}"
    )
    judgments = app.query.events_of_type("intermediary_judgment")
    if judgments:
        final = judgments[-1]
        output_hash = final.output_hash
        assert output_hash is not None
        text = app.content_store.get(ContentRef(hash=output_hash, kind="text")).decode("utf-8")
        print(f"模型输出（{len(text)} 字符）:")
        print(text)
    return 0


def _cmd_commit(path: str, message: str | None) -> int:
    app = bootstrap(path)
    session = new_session(app)
    subject = message if message is not None else "语义边界 commit"
    receipt = commit_and_record(app, session, subject)
    if receipt is None:
        print("commit 拒绝（已落 commit_rejected）")
        return 1
    print(f"commit: {receipt.commit_hash[:12]}")
    print(f"锚点: Event-Seq={receipt.event_seq} Event-Uuid={receipt.event_uuid}")
    print(f"覆盖: {receipt.event_count} 条（全序共 {receipt.total_events}）")
    return 0


def _cmd_approve(path: str, required_uuid: str, reject: bool) -> int:
    app = bootstrap(path)
    session = new_session(app)
    ref = grant_approval(app, session, required_uuid, approved=not reject)
    if ref is None:
        print(f"已否决 {required_uuid}（pep_denied/approval-rejected 已落盘）")
        return 0
    print(f"已批准 {required_uuid}")
    print(f"  approval_ref: required_id={ref.required_id} granted_id={ref.granted_id}")
    return 0


def _new_uuid_v7() -> str:
    return str(uuid_utils.uuid7())
