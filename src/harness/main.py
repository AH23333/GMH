"""仅 argparse 转发，零逻辑（蓝图 §3）；子命令由 L6 cli.py 承接（后续切片）。"""
import argparse

VERSION = "0.1.0"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness", description="git-manage-harness")
    parser.add_argument("--version", action="version", version=VERSION)
    parser.parse_args(argv)
    return 0
