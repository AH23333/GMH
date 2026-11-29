"""L5 runtime 工厂：AgentLoop 全链装配（L6 切片 B；BAILU smoke 装配固化）。

蓝图 §3 model_port.py"经 EgressProxyClient"与 bootstrap 不接 AgentLoop 裁决
（架构 v5.4.12 ⑧）的承接位：本工厂属 L5（可 import security），把
"EgressProxy 环境 + ApiModelAdapter + ToolDispatcher + AgentLoop"固化为
一个调用，装配归调用方（L6 CLI / 深度测试工具）。

凭据双入口（架构 security 薄边界语义，凭据严禁入库）：
- ``api_key``：写 ``work_dir`` 下临时凭据文件（调用方环境短暂持有，
  close() 随上下文退出删除）；
- ``credentials_file``：仓库外凭据文件直传（FileCredentialStore 形态，
  属用户文件，工厂不删）。
两入口恰传其一（fail-closed）。
"""

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from harness.context.assemble_service import AssembleService
from harness.runtime.agent_loop import AgentLoop
from harness.runtime.model_port import ApiModelAdapter
from harness.runtime.tool_dispatcher import Tool, ToolDispatcher
from harness.security.egress_client import EgressProxyClient
from harness.security.egress_proxy import (
    CredentialMapping,
    EgressConfig,
    EgressSupervisor,
)
from harness.substrate.content_store import FsContentStore
from harness.substrate.view_store import FsViewStore
from harness.versioning.event_write_service import EventWriteService
from harness.versioning.query_service import QueryService

#: BAILU 测试 API 默认形态（交接 §4.5 深度测试任务集；凭据经参数/环境变量）
DEFAULT_API_BASE_URL = "https://bailucode.com/openapi/v1"
DEFAULT_MODEL_NAME = "bailu-2.7-free"
DEFAULT_ALLOW_HOST = "bailucode.com"
DEFAULT_CREDENTIAL_SERVICE = "bailu"

#: bailu-2.7 含推理 token：max_tokens 过小会被 reasoning 耗尽（踩坑 015；
#: 深度测试 2026-11-29 实测 2048 仅余 52 字符可见输出——评审类长任务需 8192）
DEFAULT_MAX_TOKENS = 8192
DEFAULT_UPSTREAM_TIMEOUT_S = 120.0


@dataclass
class AgentRuntime:
    """工厂产物：loop + 代理生命周期绑定（上下文管理器）。"""

    loop: AgentLoop
    supervisor: EgressSupervisor
    config: EgressConfig
    work_dir: Path
    own_credentials: bool

    def __enter__(self) -> "AgentRuntime":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        """停代理（幂等）+ api_key 模式清理临时凭据文件。"""
        self.supervisor.stop()
        if self.own_credentials:
            credentials_path = Path(self.config.credentials_file)
            if credentials_path.exists():
                credentials_path.unlink()


class AppFacade(Protocol):
    """工厂所需 App 属性面（结构化协议：红线 runtime 无 bootstrap 边，不 import 容器）。"""

    @property
    def view_store(self) -> FsViewStore: ...

    @property
    def content_store(self) -> FsContentStore: ...

    @property
    def ews(self) -> EventWriteService: ...

    @property
    def query(self) -> QueryService: ...

    @property
    def assemble(self) -> AssembleService: ...


def build_runtime_config(
    *,
    api_key: str | None = None,
    credentials_file: Path | None = None,
    work_dir: Path,
    allow_host: str = DEFAULT_ALLOW_HOST,
    service: str = DEFAULT_CREDENTIAL_SERVICE,
    upstream_timeout_s: float = DEFAULT_UPSTREAM_TIMEOUT_S,
) -> EgressConfig:
    """纯装配：凭据双入口 → EgressConfig（不启动进程）。"""
    if (api_key is None) == (credentials_file is None):
        msg = "凭据入口恰传其一：api_key（临时文件）或 credentials_file（仓库外文件）"
        raise ValueError(msg)
    resolved_work_dir = Path(work_dir)
    resolved_work_dir.mkdir(parents=True, exist_ok=True)
    if api_key is not None:
        # LF-09：mkstemp 随机名——固定名 credentials.json 崩溃残留且同
        # work_dir 双实例互踩；close() 随上下文退出删除不变。
        handle, name = tempfile.mkstemp(
            prefix="credentials-", suffix=".json", dir=resolved_work_dir
        )
        with os.fdopen(handle, "w", encoding="utf-8") as f:
            f.write(json.dumps({service: api_key}))
        cred_path = Path(name)
    else:
        assert credentials_file is not None  # 恰一入口已校验
        cred_path = Path(credentials_file)
    return EgressConfig(
        ready_file=str(resolved_work_dir / "ready.json"),
        credentials_file=str(cred_path),
        allowlist=[allow_host],
        credentials=[
            CredentialMapping(
                service=service,
                header="Authorization",
                format="Bearer {key}",
                hosts=[allow_host],
            )
        ],
        egress_log=str(resolved_work_dir / "egress.jsonl"),
        upstream_timeout_s=upstream_timeout_s,
    )


def make_agent_runtime(
    app: AppFacade,
    *,
    api_key: str | None = None,
    credentials_file: Path | None = None,
    work_dir: Path,
    model_name: str = DEFAULT_MODEL_NAME,
    api_base_url: str = DEFAULT_API_BASE_URL,
    allow_host: str = DEFAULT_ALLOW_HOST,
    tools: dict[str, Tool] | None = None,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    upstream_timeout_s: float = DEFAULT_UPSTREAM_TIMEOUT_S,
) -> AgentRuntime:
    """全链装配：EgressProxy 子进程 + ApiModelAdapter + AgentLoop。

    work_dir 必填且生命周期归调用方（ready/审计/临时凭据落点）。
    """
    config = build_runtime_config(
        api_key=api_key,
        credentials_file=credentials_file,
        work_dir=work_dir,
        allow_host=allow_host,
        upstream_timeout_s=upstream_timeout_s,
    )
    supervisor = EgressSupervisor(config)
    supervisor.start()
    adapter = ApiModelAdapter(
        client=EgressProxyClient(supervisor.base_url, timeout_s=upstream_timeout_s),
        view_store=app.view_store,
        ews=app.ews,
        api_base_url=api_base_url,
        model_name=model_name,
        max_tokens=max_tokens,
    )
    loop = AgentLoop(
        assemble=app.assemble,
        model_port=adapter,
        dispatcher=ToolDispatcher(app.ews, tools or {}),
        ews=app.ews,
        query=app.query,
        content_store=app.content_store,
    )
    return AgentRuntime(
        loop=loop,
        supervisor=supervisor,
        config=config,
        work_dir=Path(work_dir),
        own_credentials=api_key is not None,
    )
