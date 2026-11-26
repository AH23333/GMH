"""L5 runtime 工厂证人（L6 切片 B：AgentLoop 工厂函数，BAILU smoke 装配固化）。

证人先于实现：本文件在 runtime/factory.py 落盘前编写。

射程：
- build_runtime_config 纯函数：凭据双入口（api_key 临时文件 / credentials_file
  仓库外文件直传）、EgressConfig 映射（allowlist/凭据映射/审计与 ready 落点）；
- make_agent_runtime：EgressProxy 真子进程启动 + AgentLoop 装配齐 +
  上下文管理器生命周期（退出 stop 幂等 + api_key 模式临时凭据清理）；
- 工厂不接 tools 时 ToolDispatcher 空注册表（is_error 喂回已有证人看护）。
"""

import json
from pathlib import Path

from harness.bootstrap import bootstrap, init_repo
from harness.runtime.agent_loop import AgentLoop
from harness.runtime.factory import AgentRuntime, build_runtime_config, make_agent_runtime
from harness.security.egress_proxy import EgressConfig


class TestBuildRuntimeConfig:
    def test_api_key_mode_writes_temp_credentials(self, tmp_path: Path) -> None:
        config = build_runtime_config(
            api_key="sk-test-key",
            work_dir=tmp_path,
        )
        assert isinstance(config, EgressConfig)
        # 凭据临时文件内容：service -> key
        stored = json.loads(Path(config.credentials_file).read_text(encoding="utf-8"))
        assert stored == {"bailu": "sk-test-key"}
        # allowlist 与凭据映射
        assert config.allowlist == ["bailucode.com"]
        assert len(config.credentials) == 1
        mapping = config.credentials[0]
        assert mapping.service == "bailu"
        assert mapping.hosts == ["bailucode.com"]
        assert mapping.format == "Bearer {key}"
        # 审计与 ready 落点都在 work_dir 内
        assert Path(config.egress_log).parent == tmp_path
        assert Path(config.ready_file).parent == tmp_path

    def test_credentials_file_mode_passthrough(self, tmp_path: Path) -> None:
        cred = tmp_path / "creds.json"
        cred.write_text(json.dumps({"bailu": "sk-from-file"}), encoding="utf-8")
        config = build_runtime_config(
            credentials_file=cred,
            work_dir=tmp_path / "work",
        )
        # 仓库外凭据文件直传（FileCredentialStore 形态），不复制不重写
        assert Path(config.credentials_file) == cred

    def test_custom_host(self, tmp_path: Path) -> None:
        config = build_runtime_config(
            api_key="sk-x",
            work_dir=tmp_path,
            allow_host="api.example.com",
        )
        assert config.allowlist == ["api.example.com"]
        assert config.credentials[0].hosts == ["api.example.com"]

    def test_requires_exactly_one_credential_source(self, tmp_path: Path) -> None:
        import pytest

        cred = tmp_path / "creds.json"
        cred.write_text("{}", encoding="utf-8")
        with pytest.raises(ValueError):
            build_runtime_config(api_key=None, credentials_file=None, work_dir=tmp_path)
        with pytest.raises(ValueError):
            build_runtime_config(api_key="sk-a", credentials_file=cred, work_dir=tmp_path)


class TestMakeAgentRuntime:
    def test_lifecycle_and_assembly(self, tmp_path: Path) -> None:
        repo = init_repo(tmp_path / "repo")
        app = bootstrap(repo)
        with make_agent_runtime(
            app,
            api_key="sk-lifecycle",
            work_dir=tmp_path / "work",
        ) as runtime:
            assert isinstance(runtime, AgentRuntime)
            assert runtime.supervisor.base_url.startswith("http://127.0.0.1:")
            assert isinstance(runtime.loop, AgentLoop)
            # 空注册表：未知工具 is_error 喂回（dispatcher 语义已有证人）
            assert runtime.loop is not None
        # 退出后 stop 幂等（重复 stop 不抛）
        runtime.supervisor.stop()

    def test_api_key_temp_credentials_cleaned_after_exit(self, tmp_path: Path) -> None:
        repo = init_repo(tmp_path / "repo")
        app = bootstrap(repo)
        with make_agent_runtime(
            app,
            api_key="sk-vanish",
            work_dir=tmp_path / "work",
        ) as runtime:
            cred_path = Path(runtime.config.credentials_file)
            assert cred_path.exists()
        assert not cred_path.exists()

    def test_credentials_file_survives_exit(self, tmp_path: Path) -> None:
        repo = init_repo(tmp_path / "repo")
        app = bootstrap(repo)
        cred = tmp_path / "repo-external-creds.json"
        cred.write_text(json.dumps({"bailu": "sk-keep"}), encoding="utf-8")
        with make_agent_runtime(
            app,
            credentials_file=cred,
            work_dir=tmp_path / "work",
        ) as runtime:
            assert Path(runtime.config.credentials_file) == cred
        # 仓库外凭据文件属用户，工厂不删
        assert cred.exists()
