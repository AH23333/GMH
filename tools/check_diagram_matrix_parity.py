"""check_diagram_matrix_parity.py — 梳理评审文档一致性对账尺（七项）。

检查：① 四角色模板图图面零事件码（rev23 拍板：码只出现在图下清单，由 ⑥ 与矩阵对账）
     ② §3.1 词表 = ③ §3.2 矩阵 = ④ §3 事件图（编号集三方全等，56）
     ⑤ §2 权限模型：角色行所用字母 ⊆ 字母表封闭集；角色行所用域名 ⊆ 域名封闭集
     ⑥ 四角色清单三列（●/◎/○）= 矩阵对应列逐格全等（●/◎ 另验条数）
     ⑦ 兜底静态：0998 词表行含 misc_captured+原述类型名；x999 五行状态=预留
零依赖：python tools/check_diagram_matrix_parity.py；exit 0=绿 1=红。
"""
import io, re, pathlib, sys

MD = pathlib.Path(__file__).resolve().parents[1] / 'docs' / '整理' / '个人梳理' / '梳理评审与细化-2026-11-26.md'
s = MD.read_text(encoding='utf-8')
fail = []

# ---- 矩阵 ----
matrix = []
for l in s.splitlines():
    if l.startswith('| ') and l.count('|') == 7 and re.search(r'●|◎|○|—', l):
        c = [x.strip() for x in l.strip('|').split('|')]
        if c[0].startswith(('编号', '---')):
            continue
        matrix.append(c)


def row_codes(r):
    return re.findall(r'\d{4}', r[0])


ROLES = [('### 4.1 普通AI', 1), ('### 4.2 中介AI', 2), ('### 4.3 子AI', 3), ('### 4.4 调查子AI', 4)]

# ---- ① 四图图面零事件码（rev23 拍板：事件码只出现在图下清单）----
for sec, col in ROLES:
    i0 = s.index(sec)
    j0 = s.index('```mermaid', i0)
    j1 = s.index('```', j0 + 10)
    codes = sorted(set(re.findall(r'\d{4}', s[j0:j1])))
    if codes:
        fail.append(f'①{sec} 图面仍含事件码 {codes}')
    print(f'{"PASS" if not codes else "FAIL"} ①{sec} 图面零事件码 残留={codes}')

# ---- ②③④ 词表=矩阵=事件图 ----
sec31 = s.split('### 3.1')[1].split('### 3.2')[0]
voc = sorted(set(re.findall(r'\| (\d{4}) \| ', sec31)))
mv = sorted({c for r in matrix for c in row_codes(r)})
diagram = s.split('## 3. 事件提交')[1].split('### 3.1')[0]
dv = sorted(set(re.findall(r'"(\d{4})', diagram)))
ok234 = len(voc) == len(mv) == len(dv) and voc == mv == dv
if not ok234:
    fail.append(f'②③④三方不等 词表={len(voc)} 矩阵={len(mv)} 图={len(dv)} '
                f'差={sorted(set(voc) ^ set(mv))}/{sorted(set(voc) ^ set(dv))}')
print(f'{"PASS" if ok234 else "FAIL"} ②③④三方对账 词表={len(voc)} 矩阵={len(mv)} 图={len(dv)}')

# ---- ⑤ 权限模型（语法约定：角色行每段 = 域:字母串(注)；字母串只含字母表；域名只在封闭集取）----
sec2 = s.split('## 2. 权限码')[1].split('### 2.1')[0]
ALPHABET = set('rwmxdscgaonG') | {'y'}  # y=回填；n=显式空段
DOMAINS = {'self', 'file', 'tools', 'skill', 'view', 'delegate', 'task', 'unit', 'batch',
           'git', 'runtime', 'audit', 'all'}
extra_chars, bad_doms = set(), set()
rows = [l for l in sec2.splitlines() if re.match(r'\| \*\*(普通AI|中介AI|子AI|调查子AI|用户|编排)', l)]
assert len(rows) == 6, f'角色行数={len(rows)}'
for row in rows:
    cell = re.search(r'`([^`]+)`', row)
    for grp in re.split(r'｜', cell.group(1)):
        grp = grp.strip()
        if re.match(r'\d{4}(/\d{4})+', grp):
            continue  # 预留段合并行仅供人读，不参与字母/域对账
        m = re.match(r'([a-z][a-z+-]*):([a-zA-Z]+)(?:\([^)]*\))?', grp)
        if not m:
            if grp:
                bad_doms.add('语法违规:' + grp[:14])
            continue
        for dom in m.group(1).split('+'):
            if dom not in DOMAINS and dom != 'all':
                bad_doms.add(dom)
        if 'all:' in grp or m.group(1) == 'all':
            continue
        for ch in m.group(2):
            if ch not in ALPHABET:
                extra_chars.add(ch)
extra_chars, bad_doms = sorted(extra_chars), sorted(bad_doms)
ok5 = not extra_chars and not bad_doms
if not ok5:
    fail.append(f'⑤权限模型越界 字母{extra_chars} 域{bad_doms}')
print(f'{"PASS" if ok5 else "FAIL"} ⑤权限模型 字母表={"".join(sorted(ALPHABET))} '
      f'越界字母={extra_chars} 越界/语法问题={bad_doms}')

# ---- ⑥ 清单三列 = 矩阵列（●/◎/○ 逐格全等；●/◎ 条数另验）----
sec_starts = [s.index(r[0]) for r in ROLES]
BULLETS = {'●': r'- \*\*自身落账 ●（(\d+) 条）\*\*：([^\n]+)',
           '◎': r'- \*\*他方代写 ◎（(\d+) 条，[^）]+）\*\*：([^\n]+)',
           '○': r'- \*\*对象位 ○（(\d+) 条，账在他方）\*\*：([^\n]+)'}
for k, (sec, col) in enumerate(ROLES):
    i0 = sec_starts[k]
    i1 = sec_starts[k + 1] if k + 1 < len(ROLES) else s.index('## 5. 顶层连通装配')
    body = s[i0:i1]
    colsets = {m: {c for r in matrix if r[col].startswith(m) for c in row_codes(r)} for m in BULLETS}
    ok6 = True
    for m, pat in BULLETS.items():
        mm = re.search(pat, body)
        if not mm:
            fail.append(f'⑥{sec} 清单缺 {m} 行')
            ok6 = False
            continue
        got = set(re.findall(r'\d{4}', mm.group(2)))
        if got != colsets[m]:
            fail.append(f'⑥{sec} 清单{m} 缺={sorted(colsets[m] - got)} 多={sorted(got - colsets[m])}')
            ok6 = False
        elif m in ('●', '◎') and int(mm.group(1)) != len(got):
            fail.append(f'⑥{sec} 清单{m} 条数{mm.group(1)}≠实点{len(got)}')
            ok6 = False
    print(f'{"PASS" if ok6 else "FAIL"} ⑥{sec} ●={len(colsets["●"])} ◎={len(colsets["◎"])} ○={len(colsets["○"])}')

# ---- ⑦ 兜底静态 ----
row998 = [l for l in sec31.splitlines() if l.startswith('| 0998 |')]
ok998 = len(row998) == 1 and 'misc_captured' in row998[0] and '原述类型名' in row998[0]
resv = {c: [l for l in sec31.splitlines() if l.startswith(f'| {c} | ')]
        for c in ('0999', '1999', '2999', '3999', '4999')}
okresv = all(len(v) == 1 and '| 预留 |' in v[0] for v in resv.values())
if not ok998:
    fail.append('⑦0998 词表行缺 misc_captured/原述类型名（或行缺失/重复）')
if not okresv:
    bad = [c for c, v in resv.items() if not (len(v) == 1 and '| 预留 |' in v[0])]
    fail.append(f'⑦段预留行状态≠预留或缺行: {bad}')
print(f'{"PASS" if ok998 and okresv else "FAIL"} ⑦兜底静态 0998字段={"OK" if ok998 else "缺"} '
      f'预留五行={"OK" if okresv else "缺"}')

print('blocks=', len(re.findall(r'```mermaid\n([\s\S]*?)```', s)))
if fail:
    print('RESULT: FAIL')
    for f in fail:
        print('  -', f)
    sys.exit(1)
print('RESULT: PASS (七项)')
