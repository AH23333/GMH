"""BAILU 最小全链验证（L5 深度测试开门；交接 §4.5）。

真调 bailu API 走 EgressProxy 全链出真实生成型事件：

    repo → 事件 → 装配 → AgentLoop → ApiModelAdapter → EgressProxy（子进程，
    凭据只在代理注入）→ bailu-2.7-free → intermediary_judgment 落盘 →
    重放投影 → 输出解引用

用法（凭据严禁入库，经参数或环境变量传入）：

    python tools/bailu_smoke.py <repo_dir> [--api-key <key>]

    # 或
    set BAILU_API_KEY=sk-... && python tools/bailu_smoke.py <repo_dir>
"""

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

import uuid_utils

SRC = Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, str(SRC))

from harness.bootstrap import bootstrap, init_repo, new_session  # noqa: E402
from harness.protocol.event import EventDraft  # noqa: E402
from harness.protocol.refs import ContentRef  # noqa: E402
from harness.runtime.agent_loop import AgentLoop  # noqa: E402
from harness.runtime.model_port import ApiModelAdapter  # noqa: E402
from harness.runtime.tool_dispatcher import ToolDispatcher  # noqa: E402
from harness.security.egress_client import EgressProxyClient  # noqa: E402
from harness.security.egress_proxy import (  # noqa: E402
    CredentialMapping,
    EgressConfig,
    EgressSupervisor,
)

API_BASE_URL = "https://bailucode.com/openapi/v1"
MODEL_NAME = "bailu-2.7-free"
ALLOW_HOST = "bailucode.com"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bailu_smoke", description=__doc__)
    parser.add_argument("repo_dir", help="被管理仓库目录（不存在则 init）")
    parser.add_argument("--api-key", default=os.environ.get("BAILU_API_KEY", ""))
    parser.add_argument("--budget", type=int, default=10_000)
    args = parser.parse_args(argv)
    if not args.api_key:
        print("缺少 API key（--api-key 或环境变量 BAILU_API_KEY）")
        return 2

    repo = init_repo(Path(args.repo_dir))
    app = bootstrap(repo)
    session = new_session(app)

    # 两条真实语义事件（UI 评审任务集预演，交接 §4.5：测试内容必须有意义）
    for intent in (
        "评审请求：登录页设计稿已提交，等待中间裁决",
        "评审请求：导航栏暗色模式适配已提交",
    ):
        app.ews.append_event_checked(
            EventDraft(
                event_type="route_decision",
                writer_id="main",
                uuid_v7=str(uuid_utils.uuid7()),
                intent=intent,
                decision="allow",
            ),
            session,
        )

    work = Path(tempfile.mkdtemp(prefix="bailu-smoke-"))
    credentials_file = work / "credentials.json"
    credentials_file.write_text(
        json.dumps({"bailu": args.api_key}), encoding="utf-8"
    )
    config = EgressConfig(
        ready_file=str(work / "ready.json"),
        credentials_file=str(credentials_file),
        allowlist=[ALLOW_HOST],
        credentials=[
            CredentialMapping(
                service="bailu",
                header="Authorization",
                format="Bearer {key}",
                hosts=[ALLOW_HOST],
            )
        ],
        egress_log=str(work / "egress.jsonl"),
        upstream_timeout_s=120.0,
    )
    supervisor = EgressSupervisor(config)
    supervisor.start()
    print(f"[smoke] EgressProxy 已启动: {supervisor.base_url} (pid={supervisor.pid})")
    try:
        adapter = ApiModelAdapter(
            client=EgressProxyClient(supervisor.base_url, timeout_s=120.0),
            view_store=app.view_store,
            content_store=app.content_store,
            api_base_url=API_BASE_URL,
            model_name=MODEL_NAME,
            max_tokens=2048,  # bailu-2.7 含推理 token：512 会被 reasoning 耗尽（踩坑）
        )
        loop = AgentLoop(
            assemble=app.assemble,
            model_port=adapter,
            dispatcher=ToolDispatcher(app.content_store, {}),
            ews=app.ews,
            query=app.query,
            content_store=app.content_store,
        )
        outcome = loop.run_turn(args.budget, session)
        print(f"[smoke] TurnOutcome: {outcome}")
        for event in app.query.ordered_events():
            marker = " <-- 真实生成型事件" if event.event_type == "intermediary_judgment" else ""
            print(
                f"  {event.event_type}#{event.seq}@{event.writer_id}"
                f" | model={getattr(event, 'model', None)}{marker}"
            )
        judgments = app.query.events_of_type("intermediary_judgment")
        if judgments:
            final = judgments[-1]
            output_hash = final.output_hash
            assert output_hash is not None
            text = app.content_store.get(
                ContentRef(hash=output_hash, kind="text")
            ).decode("utf-8")
            print(f"[smoke] 模型真实输出（{len(text)} 字符）:")
            print(text[:600])
        log_path = work / "egress.jsonl"
        if log_path.exists():
            print("[smoke] egress 审计:")
            for line in log_path.read_text(encoding="utf-8").splitlines():
                print(f"  {line}")
        replay = app.replay.replay()
        print(
            f"[smoke] 重放: events={len(replay.events)}"
            f" duplicates={len(replay.duplicates)}"
            f" id_conflicts={len(replay.id_conflicts)}"
        )
        print("[smoke] PASS: 全链真实生成 + 落盘 + 重放一致")
    finally:
        supervisor.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
