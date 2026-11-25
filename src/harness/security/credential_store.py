"""CredentialStore（L4 security 薄边界；架构 1.3 阶段 0）。

- 凭据只在代理进程注入：本模块只提供"读"，不提供"注入"；
- FileCredentialStore：JSON 文件 {service: secret}——文件在仓库外
  （凭据文件路径属配置，同 BAILU 备忘纪律：仓库内零密钥）；
- fail-closed：文件缺失 = 空库（代理侧映射命中拿不到密钥即拒发，
  不降级匿名转发）；文件存在但不可读/非法 JSON = 当场抛（配置错误
  不静默吞掉）。
"""

import json
from pathlib import Path
from typing import Protocol


class CredentialStore(Protocol):
    """凭据读取协议（代理子进程与主进程可读；写入属运维动作，不进代码）。"""

    def get(self, service: str) -> str | None:
        """按服务名取密钥；无此服务返回 None。"""
        ...


class FileCredentialStore:
    """JSON 凭据文件 {service: secret}（专用配置文件形态，仓库外）。"""

    def __init__(self, path: Path | str) -> None:
        self._path = Path(path)
        self._secrets: dict[str, str] = {}
        if not self._path.exists():
            return  # 缺失 = 空库；代理侧拒发兜底（fail-closed）
        raw = self._path.read_text(encoding="utf-8")
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            msg = f"凭据文件必须是 JSON 对象: {self._path}"
            raise ValueError(msg)
        for name, value in parsed.items():
            if not isinstance(value, str):
                msg = f"凭据值必须是字符串: {name}"
                raise ValueError(msg)
        self._secrets = parsed

    def get(self, service: str) -> str | None:
        return self._secrets.get(service)
