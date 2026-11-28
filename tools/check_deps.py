"""包依赖红线检查（蓝图 §2 依赖图为唯一真源）。

规则：
- 逐文件扫描 import，超出允许边即 FAIL；
- 相对导入一律禁止（可 grep 性；绝对 import harness.*）；
- protocol（L0）零 IO 红线：不 import 任何包外模块（蓝图 §3）；
- 顶层模块（main / bootstrap / session / __main__ / __init__）可 import 任意层。

用法：python tools/check_deps.py（退出码 0=通过，1=违规）。
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "harness"

#: 允许边（蓝图 §2 mermaid 图逐边誊写；L4→L3 已降级为 L4→L2，§1 裁决）。
#: `session` 为顶层值对象（蓝图 §3 session.py，零依赖）：各层引用它不构成
#: 分层反向边（蓝图 §2 的 L2→L4 / L4→L2 为运行时注入调用边，非 import 边）。
#: context（L3，v0.15）同款放行：AssembleService/ViewBuilder 以 SessionContext
#: 为参数类型，与 versioning/governance 先例一致。
#: runtime（L5，v0.17）同款放行：ModelPort/AgentLoop 以 SessionContext 为参数
#: 类型；runtime 依赖 security（EgressProxyClient 注入）+ context（AssembleService
#: 注入）+ versioning（EWS/PolicyRejected）+ governance（PDP 判定）在蓝图 §2 图内。
#: integration（L6，v0.18）：L6 --> L5 为蓝图 §2 图内边；protocol 为 L0 纯类型层
#: （各层先例，零依赖无反向边风险——CLI 构造 EventDraft/渲染需要值类型）；
#: bootstrap/session 为顶层域例外——接入层职责=把已装配系统暴露给外部调用者，
#: 装配调用（bootstrap）与值对象（session）不构成分层反向边（与 TOP_LEVEL
#: 白名单同源；调用点从 main.py 平移而来，净增为零）。
ALLOWED_IMPORTERS: dict[str, set[str]] = {
    "protocol": set(),
    "substrate": {"protocol"},
    "versioning": {"protocol", "substrate", "session"},
    "context": {"protocol", "substrate", "versioning", "session"},
    "governance": {"protocol", "substrate", "versioning", "session"},
    "runtime": {
        "protocol",
        "substrate",
        "versioning",
        "context",
        "governance",
        "security",
        "session",
    },
    #: product（F4）：L6 控制面消费 L7 可观测——三次图 7-1 SIGP→CP（用户控制面）
    #: + 初设 §1.4"呈现端=用户控制面（L6）"；CLI 渲染（receipt_renderer/audit_browser）
    #: 与只读查询面经此边。
    "integration": {"runtime", "protocol", "bootstrap", "session", "product"},
    "product": {"protocol", "versioning", "runtime", "integration"},
    "security": {"protocol"},
}

#: src/harness 根模块：可 import 任意层（bootstrap 装配需要，P8 白名单）
TOP_LEVEL_MODULES = {"main", "bootstrap", "session", "__main__", "__init__"}

#: protocol 零 IO 红线 denylist（蓝图 §3："L0 纯类型，零 IO"）
PROTOCOL_IO_DENYLIST = {
    "os", "sys", "io", "pathlib", "subprocess", "socket", "threading",
    "asyncio", "http", "urllib", "requests",
}

IMPORT_RE = re.compile(r"^[ \t]*(?:from|import)[ \t]+harness(?:\.([a-z_]+))?", re.MULTILINE)
RELATIVE_RE = re.compile(r"^[ \t]*(?:from|import)[ \t]+\.+", re.MULTILINE)

#: 外部轮子 import 隔离（蓝图 §13.4-3）：langgraph 只出现在指定文件
EXTERNAL_IMPORT_GUARDS: dict[str, frozenset[str]] = {
    "langgraph": frozenset({"langgraph_kernel.py"}),
}
EXTERNAL_IMPORT_RE = re.compile(r"^[ \t]*(?:from|import)[ \t]+([a-z_][a-z0-9_.]*)", re.MULTILINE)

#: LF-07 静态看护：一切 spawn 防黑窗闪——"windowsHide" 纪律（Node 术语）的
#: Python 落地为 `creationflags=CREATE_NO_WINDOW`。正则同时抓
#: subprocess.run/check_call/check_output/call、Popen、.spawn——
#: `run` 不被 spawn 词命中，须显式列出。
SPAWN_CALL_RE = re.compile(
    r"subprocess\.(?:run|Popen|check_call|check_output|call)\("
    r"|(?<![\w.])Popen\("
    r"|\.spawn\("
)
SPAWN_WINDOW = 800  # spawn 调用实参窗（多行调用内的防黑窗旗标须落在此窗）


def spawn_window_hide_violations(text: str) -> list[int]:
    """spawn 调用点缺 `CREATE_NO_WINDOW` 的行号清单（LF-07 静态看护）。

    每个调用的检查窗截止到下一调用起点（或 SPAWN_WINDOW 上限）——
    避免邻近调用的旗标遮蔽本调用的缺失。
    """
    matches = list(SPAWN_CALL_RE.finditer(text))
    bad: list[int] = []
    for index, match in enumerate(matches):
        end = match.start() + SPAWN_WINDOW
        if index + 1 < len(matches):
            end = min(end, matches[index + 1].start())
        if "CREATE_NO_WINDOW" not in text[match.start() : end]:
            bad.append(text.count("\n", 0, match.start()) + 1)
    return bad


def main() -> int:
    violations: list[str] = []
    for path in sorted(SRC.rglob("*.py")):
        rel = path.relative_to(SRC)
        parts = rel.parts
        if len(parts) == 1:
            continue  # 顶层模块：允许 import 任意层
        pkg = parts[0]
        if pkg not in ALLOWED_IMPORTERS:
            continue  # 尚未在红线图内的目录（后续切片登记后再看护）
        text = path.read_text(encoding="utf-8")
        for line_no in spawn_window_hide_violations(text):
            violations.append(
                f"{rel}: spawn 调用缺 CREATE_NO_WINDOW（LF-07 防黑窗）第 {line_no} 行"
            )
        if RELATIVE_RE.search(text):
            violations.append(f"{rel}: 禁止相对导入（用绝对 import harness.*）")
        for match in EXTERNAL_IMPORT_RE.finditer(text):
            root_pkg = match.group(1).split(".")[0]
            allowed_files = EXTERNAL_IMPORT_GUARDS.get(root_pkg)
            if allowed_files is not None and path.name not in allowed_files:
                violations.append(
                    f"{rel}: import {root_pkg} 只许出现在 {sorted(allowed_files)}"
                    "（蓝图 §13.4-3 import 隔离）"
                )
        allowed = ALLOWED_IMPORTERS[pkg]
        for match in IMPORT_RE.finditer(text):
            target = match.group(1)
            if target is None:
                violations.append(f"{rel}: 禁止裸 `import harness` / `from harness import`")
            elif target not in allowed and target != pkg:
                violations.append(
                    f"{rel}: import harness.{target} 超出允许边 {sorted(allowed)}"
                )
        if pkg == "protocol":
            for name in PROTOCOL_IO_DENYLIST:
                if re.search(rf"^[ \t]*(?:from|import)[ \t]+{name}\b", text, re.MULTILINE):
                    violations.append(f"{rel}: protocol 零 IO 红线，禁 import {name}")
    if violations:
        print("FAIL: 依赖红线违规")
        for violation in violations:
            print(f"  - {violation}")
        return 1
    print("OK: 依赖红线检查通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
