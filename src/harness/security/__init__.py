"""L4 security：薄边界（架构 1.3 阶段 0——接真实 API 模型必须同期实现）。

- CredentialStore：凭据只读协议 + 文件形态；
- EgressProxy：唯一可触网实体（子进程，allowlist + 凭据注入 + 转发审计）；
- EgressProxyClient：代理侧调用面（worker / ApiModelAdapter 用，零凭据）；
- 红线：本层只 import protocol（security={protocol}）。
"""
