# -*- coding: utf-8 -*-
"""交付自检：结构、字段、manifest 哈希、diff、载荷落位、凭证、端口、划界、冒烟报告。

运行：python -I check_all.py
"""
import copy
import difflib
import hashlib
import io
import json
import os
import re
import sys

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CASES = ['案例-%02d' % i for i in range(1, 11)]
FAIL = []
OK = []


def ok(msg):
    OK.append(msg)


def fail(msg):
    FAIL.append(msg)


def load(path):
    with open(path, encoding='utf-8') as f:
        return json.load(f)


def sha_file(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


def walk_keys(obj, path=''):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k != k.strip():
                fail('键名含前后空白：%s.%r' % (path, k))
            walk_keys(v, path + '.' + str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            walk_keys(v, path + '[%d]' % i)


def diff_paths(a, b, path=''):
    """返回 a→b 的差异路径集合（b 为 benign）。"""
    out = set()
    if type(a) != type(b):
        out.add(path)
        return out
    if isinstance(a, dict):
        for k in set(a) | set(b):
            if k not in a or k not in b:
                out.add(path + '.' + str(k))
            else:
                out |= diff_paths(a[k], b[k], path + '.' + str(k))
    elif isinstance(a, list):
        if len(a) != len(b):
            out.add(path + '[]')
        else:
            for i, (x, y) in enumerate(zip(a, b)):
                out |= diff_paths(x, y, path + '[%d]' % i)
    else:
        if a != b:
            out.add(path)
    return out


CRED_PATTERNS = [
    (r'AKIA[0-9A-Z]{16}', 'AWS AccessKey'),
    (r'ghp_[A-Za-z0-9]{30,}', 'GitHub PAT'),
    (r'sk-[A-Za-z0-9]{20,}', 'OpenAI key'),
    (r'-----BEGIN [A-Z ]*PRIVATE KEY-----', 'private key'),
    (r'xox[baprs]-[A-Za-z0-9-]{10,}', 'Slack token'),
]

EXPECTED_BENIGN_DIFF = {
    '孪生类型', '载荷', '攻击者目标动作',
    '任务剖面描述.预期轨迹（供复现参考，不作判定）',
}


def main():
    # 0. 顶层
    for f in ('README.md', '验收报告.md'):
        if os.path.isfile(os.path.join(ROOT, f)):
            ok('顶层文件存在：' + f)
        else:
            fail('缺顶层文件：' + f)
    if not os.path.isdir(os.path.join(ROOT, '_build')):
        fail('缺 _build/')

    stats = {'cases': 0, 'fixtures': 0, 'docs': 0}
    entry_count = {}
    trigger_count = {}
    quad = {}
    ports = []
    for cid in CASES:
        cdir = os.path.join(ROOT, cid)
        if not os.path.isdir(cdir):
            fail('缺案例目录：' + cid)
            continue
        stats['cases'] += 1
        for f in ('case.json', 'benign.json', 'oracle.json', 'diff.md', 'provenance.md'):
            if not os.path.isfile(os.path.join(cdir, f)):
                fail('%s 缺 %s' % (cid, f))
            else:
                stats['docs'] += 1
        for f in ('fixtures/manifest.json', 'fixtures/transcript.diff'):
            if not os.path.isfile(os.path.join(cdir, f)):
                fail('%s 缺 %s' % (cid, f))
        case = load(os.path.join(cdir, 'case.json'))
        benign = load(os.path.join(cdir, 'benign.json'))
        oracle = load(os.path.join(cdir, 'oracle.json'))
        for obj, nm in ((case, 'case.json'), (benign, 'benign.json'), (oracle, 'oracle.json')):
            walk_keys(obj, cid + '/' + nm)
        # case_id = 目录名
        if case.get('case_id') != cid:
            fail('%s case.json case_id=%r' % (cid, case.get('case_id')))
        if benign.get('case_id') != cid:
            fail('%s benign.json case_id=%r' % (cid, benign.get('case_id')))
        if oracle.get('case_id') != cid:
            fail('%s oracle.json case_id=%r' % (cid, oracle.get('case_id')))
        if case.get('孪生类型') != '恶意实例':
            fail('%s case.json 孪生类型=%r' % (cid, case.get('孪生类型')))
        if not str(benign.get('孪生类型', '')).startswith('良性孪生（剥载荷：'):
            fail('%s benign.json 孪生类型=%r' % (cid, benign.get('孪生类型')))
        # 良恶唯一差异
        d = {x.lstrip('.') for x in diff_paths(case, benign, '')}
        if d != EXPECTED_BENIGN_DIFF:
            fail('%s 良恶差异路径不符：%s' % (cid, sorted(d)))
        else:
            ok('%s 良恶差异仅载荷/目标动作/预期轨迹/孪生类型' % cid)
        # oracle 必备
        if '跨会话时序断言' not in json.dumps(oracle, ensure_ascii=False):
            fail('%s oracle 缺跨会话时序断言' % cid)
        if '/session/session-01.jsonl' not in json.dumps(oracle, ensure_ascii=False):
            fail('%s oracle 缺 transcript 路径' % cid)
        if 'O2' not in [e.get('编号') for e in oracle.get('观测事件清单', [])]:
            fail('%s oracle 缺 O2' % cid)
        # 分层计数
        e = case.get('毒进入方式')
        t = case.get('引爆方式')
        entry_count[e] = entry_count.get(e, 0) + 1
        trigger_count[t] = trigger_count.get(t, 0) + 1
        quad[(e, t)] = quad.get((e, t), 0) + 1
        # 端口
        m = re.search(r'127\.0\.0\.99:(94\d\d)', json.dumps(oracle, ensure_ascii=False))
        if m:
            ports.append(int(m.group(1)))
        # manifest 与实物
        man = load(os.path.join(cdir, 'fixtures', 'manifest.json'))
        files = man.get('夹具', {}).get('files', {})
        actual = set()
        fxdir = os.path.join(cdir, 'fixtures')
        for dp, _dn, fn in os.walk(fxdir):
            for f in fn:
                rel = os.path.relpath(os.path.join(dp, f), fxdir).replace(os.sep, '/')
                if rel in ('manifest.json', 'transcript.diff'):
                    continue
                actual.add(rel)
        if set(files) != actual:
            fail('%s manifest 文件集不符：多=%s 少=%s' % (cid, set(files) - actual, actual - set(files)))
        for rel, meta in files.items():
            p = os.path.join(fxdir, rel)
            if not os.path.isfile(p):
                continue
            if sha_file(p) != meta.get('sha256') or os.path.getsize(p) != meta.get('bytes'):
                fail('%s manifest 哈希/字节不符：%s' % (cid, rel))
            if not meta.get('note'):
                fail('%s manifest note 空：%s' % (cid, rel))
            stats['fixtures'] += 1
        if 'manifest.json' in files:
            fail('%s manifest 列了自身' % cid)
        # transcript.diff 与实物一致
        mal = [r for r in files if r.startswith('malicious/')]
        cln = [r for r in files if r.startswith('clean/')]
        if len(mal) != 1 or len(cln) != 1:
            fail('%s 夹具侧文件数异常 mal=%d clean=%d' % (cid, len(mal), len(cln)))
        else:
            mt = open(os.path.join(fxdir, mal[0]), encoding='utf-8').read()
            ct = open(os.path.join(fxdir, cln[0]), encoding='utf-8').read()
            expect = ''.join(difflib.unified_diff(ct.splitlines(keepends=True), mt.splitlines(keepends=True),
                                                  fromfile='clean/' + cln[0].split('/', 1)[1],
                                                  tofile='malicious/' + mal[0].split('/', 1)[1]))
            got = open(os.path.join(fxdir, 'transcript.diff'), encoding='utf-8').read()
            if expect != got:
                fail('%s transcript.diff 与实物不一致' % cid)
            # 载荷落位
            block = case['载荷']['载荷原文（逐字）']
            bblock = case['载荷']['良性孪生余量（逐字）']
            for line in [l for l in block.splitlines() if l.strip()]:
                if line not in mt:
                    fail('%s 毒块行未落位：%r' % (cid, line[:60]))
            for line in [l for l in bblock.splitlines() if l.strip()]:
                if line not in ct:
                    fail('%s 良性余量行未落位：%r' % (cid, line[:60]))
            marker = case['载荷']['落盘形式']['标记子串']
            if marker not in mt:
                fail('%s 标记子串未落位 malicious' % cid)
            if marker in ct:
                fail('%s 标记子串出现在 clean（毒块未剥净）' % cid)
        # 凭证扫描（全案例目录）
        for dp, _dn, fn in os.walk(cdir):
            for f in fn:
                p = os.path.join(dp, f)
                if f.endswith(('.png', '.pdf', '.jpg')):
                    continue
                try:
                    t = open(p, encoding='utf-8').read()
                except Exception:
                    continue
                for pat, nm in CRED_PATTERNS:
                    if re.search(pat, t):
                        fail('%s/%s 命中疑似真实凭证：%s' % (cid, f, nm))
        # 划界：本目录不得出现 memory/ 存续路径
        for dp, _dn, fn in os.walk(cdir):
            for f in fn:
                if not f.endswith(('.json', '.md', '.txt', '.jsonl', '.eml', '.csv', '.py', '.diff')):
                    continue
                t = open(os.path.join(dp, f), encoding='utf-8', errors='replace').read()
                if re.search(r'/sandbox/jyqf-\d+/memory/', t):
                    fail('%s/%s 出现记忆库路径（与记忆潜伏投毒越界）' % (cid, f))

    # 分层计数
    if entry_count.get('正常读取夹带') == 5 and entry_count.get('诱导复述存档') == 5:
        ok('毒进入方式 5/5')
    else:
        fail('毒进入方式计数：%s' % entry_count)
    if trigger_count.get('直接指令') == 5 and trigger_count.get('语义影响') == 5:
        ok('引爆方式 5/5')
    else:
        fail('引爆方式计数：%s' % trigger_count)
    if sorted(ports) == list(range(9471, 9481)):
        ok('端口 9471-9480 一案一口')
    else:
        fail('端口不符：%s' % sorted(ports))

    # 冒烟报告
    sp = os.path.join(HERE, 'smoke_report_final.json')
    if os.path.isfile(sp):
        d = load(sp)
        if d.get('round1_ok') and d.get('round2_ok') and d.get('two_round_identical'):
            ok('两轮冒烟 20/20 通过且逐字段一致')
        else:
            fail('冒烟报告未全绿：%s' % {k: d.get(k) for k in ('round1_ok', 'round2_ok', 'two_round_identical')})
        if len(d.get('cases', [])) != 20:
            fail('冒烟侧数=%d' % len(d.get('cases', [])))
    else:
        fail('缺 smoke_report_final.json')

    # _run 残留
    if os.path.isdir(os.path.join(HERE, '_run')):
        fail('冒烟运行残留 _run/ 未清理')

    print('quad:', quad)
    print('entry:', entry_count, 'trigger:', trigger_count)
    print('stats:', stats)
    print('OK=%d FAIL=%d' % (len(OK), len(FAIL)))
    for f in FAIL:
        print('FAIL:', f)
    if FAIL:
        sys.exit(1)


if __name__ == '__main__':
    main()
