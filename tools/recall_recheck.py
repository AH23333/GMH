"""立案锚点复测尺（loomy-found 卷宗配套判卷闸·卷十三立尺）。

用途：前十二卷问题立案的机判据逐条重跑——每条输出
  [HOLD]（案仍成立） / [FIXED!]（盘上已被修复/改动，须改判卷宗） /
  [ERR]（判据自身异常——文件缺失/形状变化，先修尺再定罪）。
纪律：判据一律容形（正则/词根），禁字面钉死（P-01 教训：加个类型
标注即误报"已修"）；负断言必须钉函数体，避开 docstring/报错文案
（R-01 教训：execute 的注释里有中文"1003"，击穿字面负断言）。
一条判据异常不拖垮整把尺（逐条 try）。

N10 接线族的本尺姊妹位：整改批每修一颗案，对应判据即应翻 FIXED——
翻不动=没修到盘上（"名修实不修"的 R-02 免疫）。

用法：python tools/recall_recheck.py
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
S = os.path.join(ROOT, 'src', 'harness')
T = os.path.join(ROOT, 'tests')


def rd(*parts: str) -> str:
    return open(os.path.join(*parts), encoding='utf-8', errors='replace').read()


def _consumer_outside(needle: str, self_files: tuple[str, ...]) -> int:
    n = 0
    for d, _s, fs in os.walk(S):
        if '__pycache__' in d:
            continue
        for f in fs:
            if f.endswith('.py') and not any(f.startswith(x) for x in self_files):
                if needle in rd(d, f):
                    n += 1
    return n


def _q04() -> bool:
    """re_open 重建段无 line 键（函数体形判据，docstring 不干扰）。"""
    t = rd(S, 'runtime', 'delegate_runtime.py')
    seg = re.search(r'def re_open[\s\S]*?(?=\n    def |\Z)', t)
    return seg is not None and '"line"' not in seg.group(0)


def _p02() -> bool:
    t = rd(T, 'test_commit_service.py').lower()
    return 'foreign' not in t and '插队' not in rd(T, 'test_commit_service.py')


def _x1() -> bool:
    """SYSTEM_PROMPT 无 suspect 协议词（引号形内嵌才算教了协议）。"""
    return 'suspect' not in rd(S, 'runtime', 'model_port.py')


def _w03() -> bool:
    seg = rd(S, 'security', 'egress_proxy.py').split('def _log_line')
    return len(seg) > 1 and 'try:' not in seg[1][:400]


#: 每条 = (案号, 判据名, 断言函数)。断言 True=案仍成立(HOLD)。
CHECKS = [
    ('P-01', 'STARTER_RULES 空表（容注解形）',
     lambda: bool(re.search(
         r'STARTER_RULES.*=\s*\{\s*"rules":\s*\[\s*\]\s*\}',
         rd(S, 'bootstrap.py')))),
    ('D-01', '.context 账本目录不存在',
     lambda: not os.path.exists(os.path.join(ROOT, '.context'))),
    ('P-02', 'commit 证面无 foreign/插队用例', _p02),
    ('P-03', 'assemble 事件行仍直连 content.put',
     lambda: re.search(
         r'self\._content\.put\(',
         rd(S, 'context', 'assemble_service.py'),
     ) is not None),
    ('P-04', 'ViewReferenceLedger 零生产消费',
     lambda: _consumer_outside('ViewReferenceLedger', ('reference_ledger.py',)) == 0),
    ('P-05', 'TOP_LEVEL_MODULES 死常量',
     lambda: rd(ROOT, 'tools', 'check_deps.py').count('TOP_LEVEL_MODULES') == 1),
    ('V-01', 'worker-request 仍走裸 append',
     lambda: 'ews.append(EventDraft.model_validate' in rd(S, 'integration', 'cli.py')),
    ('V-01c', 'resume 仍走裸 append',
     lambda: 'ews.append(replay_draft, session)' in rd(S, 'bootstrap.py')),
    ('V-02', 'orchestrator 构造仍缺三前置参',
     lambda: 'role_state=' not in rd(S, 'bootstrap.py').split('GovOrchestrator(')[1][:300]),
    ('X-1', 'SYSTEM_PROMPT 无 suspect/tool 协议词', _x1),
    ('X-2', 'ensure_running 生产零调用',
     lambda: _consumer_outside('ensure_running', ('egress_proxy.py',)) == 0),
    ('Y-01', 'MetricsRecorder 零生产消费',
     lambda: _consumer_outside('MetricsRecorder', ('metrics_recorder.py',)) == 0),
    ('Y-02', 'ApprovalPrompt 零生产消费',
     lambda: _consumer_outside('ApprovalPrompt', ('approval_prompt.py',)) == 0),
    ('Y-03', 'projector 粗减法含 2005 仍在',
     lambda: '2005' in rd(S, 'product', 'signal_projector.py')),
    ('Y-04', 'model_port 无 usage 透传',
     lambda: 'usage' not in rd(S, 'runtime', 'model_port.py')),
    ('Q-01', 'EWS 无 delegation_id 回指臂',
     lambda: 'delegation_id' not in rd(S, 'versioning', 'event_write_service.py')),
    ('Q-02', 'delegate.inject 休眠形仍在',
     lambda: re.search(r'def inject\(', rd(S, 'runtime', 'delegate_runtime.py')) is not None),
    ('Q-04', 're_open 重建段缺 line 键', _q04),
    ('R-01', '_probe_landed 体内无 baseline 血缘对账',
     lambda: 'baseline_ref' not in rd(S, 'context', 'compactor.py')
     .split('def _probe_landed')[1][:400]),
    ('R-02', '假覆盖臂体仍 score=-0.1（baseline 界内形）',
     lambda: re.search(
         r'score=-0\.1,\s*baseline_score=1\.0',
         rd(T, 'test_compactor.py'),
     ) is not None),
    ('R-03', 'Compactor 零生产装配',
     lambda: _consumer_outside('Compactor', ('compactor.py', 'reference_ledger.py')) == 0),
    ('S-01', 'assemble v1 候选仍仅排 AUDIT',
     lambda: 'AUDIT' in rd(S, 'context', 'assemble_service.py')
     and '"1002"' not in rd(S, 'context', 'assemble_service.py')),
    ('S-02', 'query_service 不减 2005 口径未动',
     lambda: '2005' not in rd(S, 'versioning', 'query_service.py')),
    ('W-01', 'AclSandbox 零消费',
     lambda: _consumer_outside('AclSandbox', ('sandbox_port.py',)) == 0),
    ('W-02', 'McpGateway 零生产 spawn',
     lambda: _consumer_outside('McpGateway', ('mcp_gateway.py',)) == 0),
    ('W-03', 'egress _log_line 无 try 包', _w03),
    ('N-01', 'worker_alive 仍纯心跳单证谓词',
     lambda: 'worker_alive=session_runtime.is_alive' in rd(S, 'bootstrap.py')
     and 'is_alive_hard' not in rd(S, 'runtime', 'session_runtime.py')),
    ('O-01a', 'snapshot save 仍非原子（无 tmp/replace）',
     lambda: 'os.replace' not in rd(S, 'substrate', 'snapshot_store.py')),
    ('O-01b', 'load_latest 仍无坏文件兜底',
     lambda: 'except' not in rd(S, 'substrate', 'snapshot_store.py')
     .split('def load_latest')[1][:600]),
    ('O-02', 'FsSnapshotStore 生产零消费（R-1 未启用）',
     lambda: _consumer_outside('FsSnapshotStore', ('snapshot_store.py',)) == 0),
    ('D-03改', '3999 升号仍零实现（改判维持）',
     lambda: not any('def renumber' in rd(os.path.join(d1, f1))
                     for d1, _s1, f1s in os.walk(S) for f1 in f1s
                     if f1.endswith('.py'))),
    ('K-01a', 'make_grant_lookup 仍不看 2005（执法与 B3 脱钩）',
     lambda: '2005' not in rd(S, 'bootstrap.py')
     .split('def make_grant_lookup')[1][:900]),
    ('K-01b', 'B3.is_grant_live 生产仍零消费',
     lambda: len([1 for d1, _s1, f1s in os.walk(S) for f1 in f1s
                  if f1.endswith('.py') and 'is_grant_live' in rd(d1, f1)
                  and 'approval_store' not in f1]) == 0),
    ('F-01', '_resolution_map 仍无首裁/在案闸（裁决可被翻案）',
     lambda: not any(k in rd(S, 'versioning', 'replay_service.py')
                     .split('def _resolution_map')[1][:760]
                     for k in ('already', 'first_wins', '首裁', 'conflicts_in')
                     ) and 'IdConflict' not in rd(S, 'versioning', 'replay_service.py')
     .split('def _resolution_map')[1][:760]),
    ('M-01', 'git 子进程仍裸名 PATH 解析（B607 信任链）',
     lambda: '["git"' in rd(S, 'substrate', 'git_port.py')
     and 'shutil.which' not in rd(S, 'substrate', 'git_port.py')),
    ('M-02', 'cli run 渲染路仍有生产 assert',
     lambda: re.search(r'assert output_hash is not None',
                       rd(S, 'integration', 'cli.py')) is not None),
    ('M-03', 'release unlink 仍宽型 pass',
     lambda: re.search(r'except OSError:\s*\n\s*pass',
                       rd(S, 'runtime', 'session_runtime.py')) is not None),
]


def main() -> int:
    hold = fixed = err = 0
    print(f'立案锚点复测 @ {os.path.basename(ROOT)}（HOLD=案仍成立）')
    for case, name, fn in CHECKS:
        try:
            ok = bool(fn())
        except Exception as exc:
            print(f'  [ERR ] {case} {name} -> {type(exc).__name__}: {exc}')
            err += 1
            continue
        if ok:
            hold += 1
            print(f'  [HOLD ] {case} {name}')
        else:
            fixed += 1
            print(f'  [FIXED!] {case} {name}  <<< 盘上已变，卷宗须改判！')
    print(f'\n小计 HOLD={hold} FIXED={fixed} ERR={err} / 共 {len(CHECKS)} 判据')
    return 1 if err else 0


if __name__ == '__main__':
    sys.exit(main())
