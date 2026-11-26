"""argparse 转发薄壳（蓝图 §3："main.py 仅 argparse 转发，零逻辑"）。

子命令实现全在 harness.integration.cli（L6 接入层，蓝图 v0.12 迁移点承接）；
本文件只保留 main 符号供入口 shim（`python harness`）与既有证人引用。
"""

from harness.integration.cli import main

__all__ = ["main"]
