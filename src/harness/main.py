"""argparse 转发 + 阶段 0 子命令（init / replay / status）。

零业务逻辑：装配与恢复/落盘语义全在 bootstrap.py，本文件只做参数解包、
调用与输出渲染（蓝图 §3"main.py 仅 argparse 转发"；L6 cli.py 在 runtime
就绪后承接完整子命令集，蓝图 v0.12 登记迁移点）。
"""

import argparse
import sys

from harness.bootstrap import (
    bootstrap,
    init_repo,
    new_session,
    record_replay_findings,
    recover_torn_tails,
)

VERSION = "0.1.0"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness", description="git-manage-harness")
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command")
    for name in ("init", "replay", "status"):
        cmd = sub.add_parser(name)
        cmd.add_argument("path", nargs="?", default=".")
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
    except FileNotFoundError as err:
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
    return 0
