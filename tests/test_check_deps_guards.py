"""check_deps 静态看护单测（LF-07 spawn 防黑窗旗标）。

证人两层：
- 合成代码串：看护正则抓得住 run/Popen/.spawn 三形、行号正确、
  CREATE_NO_WINDOW 在调用窗内即放行；
- src 实树扫描：全部源文件零违规（看护与实装同步，不漂移）。
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import check_deps  # noqa: E402


class TestSpawnWindowHideGuard:
    def test_run_with_flag_passes(self) -> None:
        code = (
            "import subprocess\n"
            "subprocess.run(\n"
            "    ['git', 'status'],\n"
            "    creationflags=_CREATE_NO_WINDOW,\n"
            ")\n"
        )
        assert check_deps.spawn_window_hide_violations(code) == []

    def test_run_without_flag_flagged_with_line_number(self) -> None:
        code = (
            "import subprocess\n"
            "subprocess.run(['git', 'status'])\n"
        )
        assert check_deps.spawn_window_hide_violations(code) == [2]

    def test_bare_popen_without_flag_flagged(self) -> None:
        code = "Popen(['x'])\n"
        assert check_deps.spawn_window_hide_violations(code) == [1]

    def test_popen_with_flag_in_window_passes(self) -> None:
        code = (
            "subprocess.Popen(\n"
            "    [sys.executable, '-m', 'mod'],\n"
            "    stdout=subprocess.DEVNULL,\n"
            "    creationflags=_CREATE_NO_WINDOW,\n"
            ")\n"
        )
        assert check_deps.spawn_window_hide_violations(code) == []

    def test_spawn_method_without_flag_flagged(self) -> None:
        code = "loop.spawn(cmd)\n"
        assert check_deps.spawn_window_hide_violations(code) == [1]

    def test_multiple_calls_each_reported(self) -> None:
        code = (
            "subprocess.run(['a'])\n"
            "Popen(['b'], creationflags=_CREATE_NO_WINDOW)\n"
            "subprocess.check_call(['c'])\n"
        )
        assert check_deps.spawn_window_hide_violations(code) == [1, 3]

    def test_plain_function_call_not_flagged(self) -> None:
        code = "runner(command='git')\n"
        assert check_deps.spawn_window_hide_violations(code) == []

    def test_real_src_tree_has_zero_violations(self) -> None:
        """实树集成证人：看护与 LF-07 实装同步，src 下零违规。"""
        for path in sorted((ROOT / "src" / "harness").rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            assert check_deps.spawn_window_hide_violations(text) == [], str(
                path.relative_to(ROOT)
            )
