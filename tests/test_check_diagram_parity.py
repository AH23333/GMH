"""证人：对账尺整尺绿（批次⑦ N1/N2/N3 入尺；工具 exit 0=全项 PASS）。

对账尺=文档漂移早期发现位（盘点册乙-2 批次⑦收口）：N1 trailer 五键契约+锚定前重放、
N2 审计白名单三方对账（侧车↔registry↔decision）、N3 域表两张封闭表↔domains.py。
pytest 侧以子进程整尺跑一遍——尺红当场红，不必等人工跑尺才发现漂移。
"""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "check_diagram_matrix_parity.py"


def test_reconciliation_tool_passes() -> None:
    proc = subprocess.run(
        [sys.executable, str(TOOL)],
        cwd=ROOT,
        capture_output=True,
        encoding="utf-8",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        timeout=120,
    )
    assert proc.returncode == 0, f"对账尺红：\n{proc.stdout}\n{proc.stderr}"
    assert "RESULT: PASS" in proc.stdout
