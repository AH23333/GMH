"""export_sidecar.py — 评审文 §3.1 统一事件表 → 机器可读侧车（四次设计 D24）。

D18/D24：对账尺锚定从"解析 markdown 结构"改为"解析随文机器可读侧车"。
本工具从评审文 §3.1（含"类"列，R-6）导出 54 词全量（编号/中英/类/归属矩阵），
真源表变更后重跑本工具随动更新；test_sidecar_sync 校验文↔车漂移即 FAIL。

零第三方依赖：python tools/export_sidecar.py；exit 0=导出成功且基数校验过。
"""

from __future__ import annotations

import datetime as dt
import json
import pathlib
import re
import subprocess
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")  # Windows 控制台中文防 mojibake

ROOT = pathlib.Path(__file__).resolve().parents[1]
MD = ROOT / "docs" / "整理" / "个人梳理" / "梳理评审与细化-2026-11-26.md"
OUT = ROOT / "docs" / "整理" / "个人梳理" / "评审事件表.sidecar.json"

EXPECTED_TOTAL = 54
EXPECTED_GENERATED = 5
KINDS = {"生成型": "generated", "确定型": "deterministic"}
ROLE_KEYS = ("common", "intermediary", "sub", "investigator", "orchestrator")


def git_short_rev() -> str:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        return out.stdout.strip()
    except Exception:
        return "unknown"


def normalize_mark(cell: str) -> str:
    """归属格 → ●/○/—/''（剥'○ 发起'等注记尾，仅取首个符号）。"""
    cell = cell.strip()
    if not cell:
        return ""
    return cell[0] if cell[0] in {"●", "○", "—"} else ""


def parse_section(text: str) -> list[dict]:
    i0 = text.index("### 3.1 统一事件表")
    i1 = text.index("### 3.1.1")
    section = text[i0:i1]
    words: list[dict] = []
    for line in section.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) != 10 or not re.fullmatch(r"\d{4}", cells[0]):
            continue  # 表头/分隔行/治理六词详表（不同行形）一律跳过
        kind = KINDS.get(cells[8])
        if kind is None:
            raise SystemExit(f"FAIL 侧车导出 {cells[0]}：'类'列非法值 {cells[8]!r}（R-6 类列）")
        words.append({
            "code": cells[0],
            "zh": cells[1].replace("**", ""),
            "en": cells[2].replace("`", ""),
            "kind": kind,
            "attribution": {
                k: normalize_mark(v)
                for k, v in zip(ROLE_KEYS, cells[3:8], strict=False)
            },
        })
    return words


def main() -> int:
    text = MD.read_text(encoding="utf-8")
    words = parse_section(text)
    codes = [w["code"] for w in words]
    problems: list[str] = []
    if len(words) != EXPECTED_TOTAL:
        problems.append(f"词数={len(words)}≠{EXPECTED_TOTAL}")
    if len(codes) != len(set(codes)):
        dup = sorted({c for c in codes if codes.count(c) > 1})
        problems.append(f"编号重复={dup}")
    gen = [w for w in words if w["kind"] == "generated"]
    if len(gen) != EXPECTED_GENERATED:
        problems.append(f"生成型={len(gen)}≠{EXPECTED_GENERATED}（N4 基数）")
    if problems:
        print("RESULT: FAIL")
        for p in problems:
            print("  -", p)
        return 1

    payload = {
        "source": "梳理评审与细化-2026-11-26.md#§3.1",
        "rev": git_short_rev(),
        "generated_at": dt.date.today().isoformat(),
        # 表序=权威序（评审"清单=§3.1 表编排列"）；兜底词 0998/3999 在表尾，不排序
        "words": words,
    }
    OUT.write_text(
        json.dumps(payload, ensure_ascii=False, indent=1) + "\n", encoding="utf-8",
    )
    per_role = {
        k: {m: sum(1 for w in words if w["attribution"][k] == m) for m in ("●", "○", "—", "")}
        for k in ROLE_KEYS
    }
    print(f"导出 {len(words)} 词 → {OUT.relative_to(ROOT)}  rev={payload['rev']}")
    print(f"生成型 {len(gen)}：{'/'.join(w['code'] for w in gen)}（N4 派生集）")
    for k, cnt in per_role.items():
        print(f"  {k:<13} ●={cnt['●']:<3} ○={cnt['○']:<3} —={cnt['—']:<3} 空={cnt['']}")
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
