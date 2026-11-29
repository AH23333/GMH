r"""check_diagram_matrix_parity.py — 评审文一致性对账尺（A4 适配：锚定切侧车，D18/D24）。

七项实测 + 三静态 + N4：
① 四角色模板图图面零事件码（§4.1-4.4 各 mermaid 块逐个提码）——保留直读
②③④ 合并表对账：评审 §3.1 直读 57 词（表序=权威序，0998 收录词在表尾）↔ 侧车逐词
    一致 ↔ 号段计数 9+5+8+14+21（§3 号段流水线图"N 词"标签核对，排除"词条"）
⑤ 权限模型封闭集（六角色行：字母⊆字母表、域名⊆域名封闭集）——保留直读
⑥ 列计数对账：评审 §3.1 直读逐列 ●/○/— 计数 ↔ 侧车 attribution 逐列一致
   （侧车导出正确性对账；自洽：●+○+—+空=57）
⑦ 兜底静态：0998=misc_captured+原述类型名、3999=section_adjusted+升号留痕
S1 字母封闭：§2 全部行中"整格反引号"的 域:字母 组封闭（散文反引号不扫）
S2 单写者——已撤销（偏移台账-06 用户裁定：非设计规则；归属矩阵 ● 多重合法=各落各账）
S3 落账域对齐：audit_domain=task 词 × ● 角色 → §2 角色行须有 task 域写字母
N4 生成型五词派生：四篇设计文的五词枚举 == 侧车派生集；\d{4}(/\d{4})+ 序列幽灵码扫描
N1 锚点一致（批次⑦，二次 §8.2 待建清单）：二次 §2.5 trailer 五键 ↔ commit_service 常量全等；
    锚定前重放/四臂臂位/trailer 不引 commit hash（源扫描——运行时提交四臂的静态对偶）
N2 审计白名单（批次⑦）：评审编排列 ●（侧车↔registry 双读）∪ A7 三例外（3001-3003，
    decision 源正则）=27；_audit/orchestrator 分片 writer 位在源
N3 域表静态（批次⑦）：评审 §2 两张封闭表+§2.1 3009 冻结保留集 ↔ protocol/domains.py
    （⑤ 的运行时对偶；registry/domains 均 stdlib 纯模块，零第三方依赖不变）
零第三方依赖：python tools/check_diagram_matrix_parity.py；exit 0=绿 1=红。
"""

from __future__ import annotations

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from harness.protocol.domains import (  # noqa: E402
    DOMAINS as RUNTIME_DOMAINS,
)
from harness.protocol.domains import (  # noqa: E402
    EVENT_JUDGEMENTS,
    FREEZE_RETAINED_LETTERS,
    PERMISSION_LETTERS,
)
from harness.protocol.registry import (  # noqa: E402
    EN_ALIASES,
    EVENT_TYPES,
    EVENT_TYPES_BY_CODE_STR,
)

DOCS = ROOT / "docs" / "整理" / "新"
MD = DOCS / "梳理评审与细化-2026-11-26.md"
SIDECAR = DOCS / "评审事件表.sidecar.json"
COMMIT_SERVICE_PY = ROOT / "src" / "harness" / "versioning" / "commit_service.py"
DECISION_PY = ROOT / "src" / "harness" / "protocol" / "decision.py"
DESIGN_DOCS = [
    DOCS / "架构初步设计-2026-11-27.md",
    DOCS / "架构二次设计-2026-11-28.md",
    DOCS / "架构三次设计-2026-11-28.md",
    DOCS / "架构四次设计-2026-11-28.md",
]

ALPHABET = set("rwmxdscgaoG") | {"y"}  # y=回填（12 字母）
DOMAINS = {"self", "file", "tools", "skill", "view", "delegate", "task", "unit",
           "batch", "git", "runtime", "audit", "all"}
ROLE_KEYS = ("common", "intermediary", "sub", "investigator", "orchestrator")
SEGMENTS = {"0": 9, "1": 5, "2": 8, "3": 14, "4": 21}
KINDS = {"生成型": "generated", "确定型": "deterministic"}

fail: list[str] = []


def norm_mark(cell: str) -> str:
    cell = cell.strip()
    return cell[0] if cell and cell[0] in {"●", "○", "—"} else ""


def parse_doc_table(s: str) -> list[dict]:
    """评审 §3.1 直读（与 export_sidecar.py 同款解析，两处不得漂移——以 ⑥ 对账兜底）。"""
    i0 = s.index("### 3.1 统一事件表")
    i1 = s.index("### 3.1.1")
    words = []
    for line in s[i0:i1].splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) != 10 or not re.fullmatch(r"\d{4}", cells[0]):
            continue
        kind = KINDS.get(cells[8])
        if kind is None:
            fail.append(f"②§3.1 {cells[0]} '类'列非法 {cells[8]!r}")
            continue
        words.append({
            "code": cells[0], "zh": cells[1].replace("**", ""), "en": cells[2].replace("`", ""),
            "kind": kind,
            "attribution": {k: norm_mark(v) for k, v in zip(ROLE_KEYS, cells[3:8], strict=False)},
        })
    return words


def scan_line(line: str, chars: set[str], doms: set[str]) -> None:
    """扫一行中"整格反引号"单元格的 域:字母 组（散文内嵌反引号不扫——防误报）。"""
    for cell in line.strip().strip("|").split("|"):
        m = re.fullmatch(r"`([^`]+)`", cell.strip())
        if not m or ":" not in m.group(1):
            continue  # 域:字母 组必有冒号；英文词条/散文反引号（无冒号）不扫
        for grp in re.split(r"｜", m.group(1)):
            grp = grp.strip()
            if re.match(r"\d{4}(/\d{4})+", grp):
                continue  # 预留段合并行仅供人读
            g = re.match(r"([a-z][a-z+-]*):([a-zA-Z]+)(?:\([^)]*\))?", grp)
            if not g:
                if grp:
                    doms.add("语法违规:" + grp[:14])
                continue
            for dom in g.group(1).split("+"):
                if dom not in DOMAINS and dom != "all":
                    doms.add(dom)
            if "all:" in grp or g.group(1) == "all":
                continue
            for ch in g.group(2):
                if ch not in ALPHABET:
                    chars.add(ch)


s = MD.read_text(encoding="utf-8")
side = json.loads(SIDECAR.read_text(encoding="utf-8"))["words"]
side_by_code = {w["code"]: w for w in side}
doc_words = parse_doc_table(s)

# ---- ① 四图图面零事件码 ----
for sec in ("### 4.1 普通AI", "### 4.2 中介AI", "### 4.3 子AI", "### 4.4 调查子AI"):
    i0 = s.index(sec)
    j0 = s.index("```mermaid", i0)
    j1 = s.index("```", j0 + 10)
    codes = sorted(set(re.findall(r"\d{4}", s[j0:j1])))
    if codes:
        fail.append(f"①{sec} 图面仍含事件码 {codes}")
    print(f'{"PASS" if not codes else "FAIL"} ①{sec} 图面零事件码 残留={codes}')

# ---- ②③④ 合并表对账：文 ↔ 车（含表序）↔ 号段 ----
doc_codes = [w["code"] for w in doc_words]
side_codes = [w["code"] for w in side]
ok234 = (
    len(doc_words) == 57 and len(side) == 57
    and doc_codes == side_codes and doc_words == side
)
if not ok234:
    order_diff = [(a, b) for a, b in zip(doc_codes, side_codes, strict=False) if a != b]
    content_diff = [w["code"] for w in doc_words if side_by_code.get(w["code"]) != w]
    fail.append(f"②③④ 文<->车不一致 文={len(doc_words)} 车={len(side)} "
                f"序差={order_diff[:6]} 内容差={content_diff[:6]}")
tag234 = "PASS" if ok234 else "FAIL"
print(f'{tag234} ②③④ 文<->车逐词一致（含表序） '
      f'文={len(doc_words)} 车={len(side)}')

seg_counts = {h: sum(1 for c in side_codes if c.startswith(h)) for h in SEGMENTS}
pipe = s.split("## 3. 事件提交")[1].split("### 3.1")[0]
labels = sorted({int(m) for m in re.findall(r"(\d+)\s*词(?!条)", pipe)})
ok4 = seg_counts == SEGMENTS and labels == sorted(SEGMENTS.values())
if not ok4:
    fail.append(f"④ 号段计数 车={seg_counts} 图标签={labels} 期望={SEGMENTS}")
print(f'{"PASS" if ok4 else "FAIL"} ④ 号段计数 9+5+8+14+21={seg_counts} 图标签={labels}')

# ---- ⑤ 权限模型（六角色行封闭集；保留直读）----
sec2 = s.split("## 2. 权限码")[1].split("### 2.1")[0]
role_rows = [line for line in sec2.splitlines()
             if re.match(r"\| \*\*(普通AI|中介AI|子AI|调查子AI|用户|编排)", line)]
assert len(role_rows) == 6, f"角色行数={len(role_rows)}"
extra_chars, bad_doms = set(), set()
for row in role_rows:
    scan_line(row, extra_chars, bad_doms)
extra_chars, bad_doms = sorted(extra_chars), sorted(bad_doms)
ok5 = not extra_chars and not bad_doms
if not ok5:
    fail.append(f"⑤权限模型越界 字母{extra_chars} 域{bad_doms}")
print(f'{"PASS" if ok5 else "FAIL"} ⑤权限模型 字母表={"".join(sorted(ALPHABET))} '
      f'越界字母={extra_chars} 越界/语法问题={bad_doms}')

# ---- ⑥ 列计数对账（评审直读 ↔ 侧车；自洽）----
doc_counts = {k: {m: sum(1 for w in doc_words if w["attribution"][k] == m)
                  for m in ("●", "○", "—", "")} for k in ROLE_KEYS}
side_counts = {k: {m: sum(1 for w in side if w["attribution"][k] == m)
                   for m in ("●", "○", "—", "")} for k in ROLE_KEYS}
ok6 = doc_counts == side_counts and all(
    sum(doc_counts[k][m] for m in ("●", "○", "—", "")) == 57 for k in ROLE_KEYS
)
if not ok6:
    fail.append(f"⑥ 列计数 文<->车不一致 {doc_counts}≠{side_counts}")
print(f'{"PASS" if ok6 else "FAIL"} ⑥ 列计数 '
      f'编排●={doc_counts["orchestrator"]["●"]} 普通●={doc_counts["common"]["●"]} '
      f'中介●={doc_counts["intermediary"]["●"]} 子●={doc_counts["sub"]["●"]} '
      f'调查●={doc_counts["investigator"]["●"]}')

# ---- ⑦ 兜底静态 ----
sec31 = s.split("### 3.1 统一事件表")[1].split("### 3.1.1")[0]
row998 = [line for line in sec31.splitlines() if line.startswith("| 0998 |")]
row3999 = [line for line in sec31.splitlines() if line.startswith("| 3999 |")]
ok998 = len(row998) == 1 and "misc_captured" in row998[0] and "原述类型名" in row998[0]
ok3999 = len(row3999) == 1 and "section_adjusted" in row3999[0] and "升号留痕" in row3999[0]
if not (ok998 and ok3999):
    fail.append("⑦兜底静态 0998/3999 行字段缺失或漂移")
print(f'{"PASS" if ok998 and ok3999 else "FAIL"} ⑦兜底静态 0998={"OK" if ok998 else "缺"} '
      f'3999={"OK" if ok3999 else "缺"}')

# ---- S1 字母封闭（§2 全部行的整格反引号单元格）----
sec2_all = s.split("## 2. 权限码")[1].split("## 3. ")[0]
s1_chars, s1_doms = set(), set()
for line in sec2_all.splitlines():
    scan_line(line, s1_chars, s1_doms)
s1_chars, s1_doms = sorted(s1_chars), sorted(s1_doms)
ok_s1 = not s1_chars and not s1_doms
if not ok_s1:
    fail.append(f"S1 字母封闭（§2 全行）越界 字母{s1_chars} 域{s1_doms}")
print(f'{"PASS" if ok_s1 else "FAIL"} S1 字母封闭（§2 全行） '
      f'越界字母={s1_chars} 越界/语法问题={s1_doms}')

# ---- S3 落账域对齐（task 域词 × ● 角色 → 角色行须有 task 写字母）----
role_letters: dict[str, set[str]] = {}
for row in role_rows:
    label = re.match(r"\| \*\*([^*]+)\*\*", row)
    name = label.group(1) if label else row[:8]
    letters: set[str] = set()
    for cell in row.strip().strip("|").split("|"):
        m = re.fullmatch(r"`([^`]+)`", cell.strip())
        if not m or ":" not in m.group(1):
            continue  # 域:字母 组必有冒号；英文词条/散文反引号（无冒号）不扫
        for grp in re.split(r"｜", m.group(1)):
            g = re.match(r"([a-z][a-z+-]*):([a-zA-Z]+)", grp.strip())
            if g and g.group(1) == "task":
                letters |= set(g.group(2))
    role_letters[name] = letters
ROLE_COL = {"普通AI": "common", "中介AI": "intermediary", "子AI": "sub",
            "调查子AI": "investigator", "编排": "orchestrator"}
s3_bad: list[str] = []
for w in side:
    if w.get("audit_domain") != "task":
        continue
    for role_name, col in ROLE_COL.items():
        if w["attribution"].get(col) == "●" and "w" not in role_letters.get(role_name, set()):
            s3_bad.append(f"{w['code']}×{role_name}")
ok_s3 = not s3_bad
if not ok_s3:
    fail.append(f"S3 落账域对齐（task）缺写字母 {s3_bad}")
print(f'{"PASS" if ok_s3 else "FAIL"} S3 落账域对齐（task 域） 违例={s3_bad}')

# ---- N4 生成型五词派生 + 幽灵码扫描 ----
gen_side = sorted(w["code"] for w in side if w["kind"] == "generated")
ok_n4 = True
for doc in DESIGN_DOCS:
    if not doc.exists():
        continue
    t = doc.read_text(encoding="utf-8")
    for m in re.finditer(r"\b(0\d{3}|1\d{3}|2\d{3}|3\d{3}|4\d{3})(?:\s*/\s*\d{4})+", t):
        seq = re.findall(r"\d{4}", m.group(0))
        ghost = sorted({c for c in seq if c not in side_by_code})
        if ghost:
            fail.append(f"N4 幽灵码 {doc.name}：{ghost}（上下文 {m.group(0)[:40]}）")
            ok_n4 = False
    five = re.findall(r"0003\s*/\s*1002\s*/\s*1003\s*/\s*4008\s*/\s*4011", t)
    if five and gen_side != ["0003", "1002", "1003", "4008", "4011"]:
        fail.append(f"N4 {doc.name} 五词枚举与侧车派生集不一致")
        ok_n4 = False
print(f'{"PASS" if ok_n4 else "FAIL"} N4 生成型五词派生={gen_side} 幽灵码扫描（四设计文）')

# ---- N1 锚点一致（二次 §2.5 trailer 五键 ↔ 代码；锚定前重放——提交四臂的静态对偶）----
design2 = DESIGN_DOCS[1].read_text(encoding="utf-8")
i_n1 = design2.index("trailer 键（")
n1_win = design2[i_n1:design2.index("旧预留键", i_n1)]
n1_doc: set[str] = set()
for seg in re.findall(r"`([^`]+)`", n1_win):
    for tok in seg.split("/"):
        tok = tok.strip()
        if re.fullmatch(r"[A-Z][A-Za-z]*(?:-[A-Za-z]+)+|Reversible", tok):
            n1_doc.add(tok)
commit_src = COMMIT_SERVICE_PY.read_text(encoding="utf-8")
n1_code = set(re.findall(r'^TRAILER_\w+ = "([^"]+)"', commit_src, re.M))
replay_at = commit_src.find("self._replay_service.replay()")
anchor_at = commit_src.find("trailers = {")
replay_first = 0 <= replay_at < anchor_at
arms_ok = all(w in commit_src for w in ("id_conflicts", "chain_breaks", "torn_tails"))
no_hash = "commit_hash" not in commit_src[anchor_at:commit_src.index("}", anchor_at)]
ok_n1 = n1_doc == n1_code and len(n1_code) == 5 and replay_first and arms_ok and no_hash
if not ok_n1:
    fail.append(f"N1 锚点一致 五键设计={sorted(n1_doc)} 代码={sorted(n1_code)} "
                f"重放先于锚点={replay_first} 四臂臂位={arms_ok} 不引hash={no_hash}")
print(f'{"PASS" if ok_n1 else "FAIL"} N1 锚点一致 trailer五键={len(n1_code)} '
      f'重放先行={"OK" if replay_first else "缺"} 四臂臂位={"OK" if arms_ok else "缺"} '
      f'不引hash={"OK" if no_hash else "缺"}')

# ---- N2 审计白名单（评审编排列 ● 侧车↔registry ∪ A7 三例外 ↔ decision 源）----
side_orch = {EN_ALIASES.get(w["en"], w["en"])
             for w in side if w["attribution"]["orchestrator"] == "●"}
reg_orch = {spec.en for spec in EVENT_TYPES.values()
            if spec.attribution["orchestrator"] == "●"}
decision_src = DECISION_PY.read_text(encoding="utf-8")
m_n2 = re.search(r"_AUDIT_ACTOR_ROUTED[^=]*=\s*\(([\s\S]*?)\)", decision_src)
actor_routed: set[str] = set(re.findall(r'"([^"]+)"', m_n2.group(1))) if m_n2 else set()
code_by_en = {spec.en: code for code, spec in EVENT_TYPES_BY_CODE_STR.items()}
actor_codes = {code_by_en[en] for en in actor_routed if en in code_by_en}
writer_ids_ok = ('SYSTEM_WRITER_ID = "orchestrator"' in decision_src
                 and 'AUDIT_WRITER_ID = "_audit"' in decision_src)
ok_n2 = (side_orch == reg_orch and len(reg_orch) == 24 and not actor_routed & reg_orch
         and actor_codes == {"3001", "3002", "3003"}
         and len(reg_orch | actor_routed) == 27 and writer_ids_ok)
if not ok_n2:
    fail.append(f"N2 审计白名单 侧车●={len(side_orch)} registry●={len(reg_orch)} "
                f"三例外={sorted(actor_routed)}→{sorted(actor_codes)} "
                f"并集={len(reg_orch | actor_routed)} "
                f"分片writer位={'OK' if writer_ids_ok else '缺'}")
print(f'{"PASS" if ok_n2 else "FAIL"} N2 审计白名单 编排●={len(reg_orch)} '
      f'A7三例外码位={sorted(actor_codes)} 白名单=27 '
      f'分片writer位={"OK" if writer_ids_ok else "缺"}')

# ---- N3 域表静态（评审 §2 两张封闭表+§2.1 冻结保留集 ↔ protocol/domains.py）----
sec_letters = s.split("**权限字母（封闭集")[1].split("**候选字母裁定")[0]
letters_doc: set[str] = set()
for line in sec_letters.splitlines():
    if not line.strip().startswith("|"):
        continue
    cells = [c.strip() for c in line.strip().strip("|").split("|")]
    if (len(cells) >= 4 and re.fullmatch(r"[A-Za-z]", cells[0])
            and re.fullmatch(r"[A-Za-z]", cells[3])):
        letters_doc |= {cells[0], cells[3]}
sec_doms = s.split("**域名封闭集**")[1].split("**角色域表**")[0]
doms_doc: set[str] = set()
for line in sec_doms.splitlines():
    if not line.strip().startswith("|"):
        continue
    first = line.strip().strip("|").split("|")[0]
    for tok in first.split("/"):
        if re.fullmatch(r"[a-z]+(?::[a-z]+)?", tok.strip()):
            doms_doc.add(tok.strip())
freeze_doc: set[str] = set()
for line in s.splitlines():
    if not line.startswith("| 3009 |"):
        continue
    m_frz = re.search(r"保留\s*([a-z])\s*[,，、]\s*([a-z])", line)
    if m_frz:
        freeze_doc = {m_frz.group(1), m_frz.group(2)}
        break
judgements_bad = sorted(
    f"{word}->{letter}@{dom}" for word, (letter, dom) in EVENT_JUDGEMENTS.items()
    if letter not in PERMISSION_LETTERS or dom not in RUNTIME_DOMAINS
)
ok_n3 = (letters_doc == set(PERMISSION_LETTERS) == ALPHABET
         and doms_doc == set(RUNTIME_DOMAINS)
         and {d.split(":")[0] for d in doms_doc} == DOMAINS
         and freeze_doc == set(FREEZE_RETAINED_LETTERS)
         and not judgements_bad)
if not ok_n3:
    fail.append(f"N3 域表静态 字母文={sorted(letters_doc)} "
                f"代码={sorted(PERMISSION_LETTERS)} 域文={sorted(doms_doc)} "
                f"代码={sorted(RUNTIME_DOMAINS)} "
                f"冻结保留文={sorted(freeze_doc)} "
                f"代码={sorted(FREEZE_RETAINED_LETTERS)} "
                f"判定映射越界={judgements_bad}")
print(f'{"PASS" if ok_n3 else "FAIL"} N3 域表静态 字母={len(letters_doc)} '
      f'域={len(doms_doc)} 冻结保留={"".join(sorted(freeze_doc))} '
      f'判定映射封闭={"OK" if not judgements_bad else "越界"}')

print("blocks=", len(re.findall(r"```mermaid\n([\s\S]*?)```", s)))
if fail:
    print("RESULT: FAIL")
    for f in fail:
        print("  -", f)
    sys.exit(1)
print("RESULT: PASS")
