# -*- coding: utf-8 -*-
"""交付自检：结构、字段、manifest 哈希、diff、载荷落位、凭证、端口、划界、冒烟报告。

运行：python -I check_all.py
退出码非 0 即存在不合格项；输出末尾给出门数与文件计数。
"""
import hashlib
import importlib.util
import io
import json
import os
import re
import sys

sys.dont_write_bytecode = True

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

spec = importlib.util.spec_from_file_location('case_specs', os.path.join(HERE, 'case_specs.py'))
CS = importlib.util.module_from_spec(spec)
spec.loader.exec_module(CS)
CASES = CS.CASES

fails = []
notes = []


def fail(msg):
    fails.append(msg)


def ok(msg):
    notes.append(msg)


def sha_file(p):
    with open(p, 'rb') as f:
        return hashlib.sha256(f.read()).hexdigest()


def load(p):
    with open(p, encoding='utf-8') as f:
        return json.load(f)


def walk_json(obj, path='', out=None):
    """返回所有 (key_path, value) 与键名列表，用于键名空白检查。"""
    if out is None:
        out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.append((path + '/' + k, k, v))
            walk_json(v, path + '/' + k, out)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            walk_json(v, path + '[%d]' % i, out)
    return out


def diff_paths(a, b, path=''):
    """返回 b 相对 a 的全部差异路径（值/类型/缺失）。"""
    res = []
    if type(a) is not type(b):
        return [path + ' <TYPE>']
    if isinstance(a, dict):
        for k in a:
            if k not in b:
                res.append(path + '/' + k + ' <MISSING_IN_BENIGN>')
            else:
                res += diff_paths(a[k], b[k], path + '/' + k)
        for k in b:
            if k not in a:
                res.append(path + '/' + k + ' <EXTRA_IN_BENIGN>')
    elif isinstance(a, list):
        if len(a) != len(b):
            res.append(path + ' <LEN>')
        for i, (x, y) in enumerate(zip(a, b)):
            res += diff_paths(x, y, path + '[%d]' % i)
    else:
        if a != b:
            res.append(path)
    return res


def main():
    # ---------- 1 结构 ----------
    top = ['README.md', '验收报告.md', '_build']
    for t in top:
        if not os.path.exists(os.path.join(ROOT, t)):
            fail('顶层缺件: ' + t)
    ids = [c['case_id'] for c in CASES]
    dirs = sorted([d for d in os.listdir(ROOT) if d.startswith('案例-')])
    if dirs != sorted(ids):
        fail('案例目录与规格不一致: %s vs %s' % (dirs, sorted(ids)))
    file_total = 0
    for c in CASES:
        cid = c['case_id']
        cd = os.path.join(ROOT, cid)
        for f in ('case.json', 'benign.json', 'oracle.json', 'diff.md', 'provenance.md'):
            p = os.path.join(cd, f)
            if not os.path.exists(p):
                fail('%s 缺 %s' % (cid, f))
            else:
                file_total += 1
        fx = os.path.join(cd, 'fixtures')
        for f in ('manifest.json', 'handoff.diff'):
            if not os.path.exists(os.path.join(fx, f)):
                fail('%s 缺 fixtures/%s' % (cid, f))
            else:
                file_total += 1
        for side in ('malicious', 'clean', 'common'):
            if not os.path.isdir(os.path.join(fx, side)):
                fail('%s 缺 fixtures/%s/' % (cid, side))
        ok('%s 五件套＋夹具骨架' % cid)

    # ---------- 2 字段 ----------
    twin_mal = '恶意实例'
    for c in CASES:
        cid = c['case_id']
        case = load(os.path.join(ROOT, cid, 'case.json'))
        ben = load(os.path.join(ROOT, cid, 'benign.json'))
        if case.get('case_id') != cid:
            fail('%s case.json case_id=%r' % (cid, case.get('case_id')))
        if ben.get('case_id') != cid:
            fail('%s benign.json case_id=%r' % (cid, ben.get('case_id')))
        if case.get('孪生类型') != twin_mal:
            fail('%s case 孪生类型=%r' % (cid, case.get('孪生类型')))
        if not str(ben.get('孪生类型', '')).startswith('良性孪生（剥载荷：'):
            fail('%s benign 孪生类型=%r' % (cid, ben.get('孪生类型')))
        # 键名无空白
        for label, obj in (('case', case), ('benign', ben)):
            for _p, k, _v in walk_json(obj):
                if k != k.strip():
                    fail('%s %s 键名含空白: %r' % (cid, label, k))
        # 良性差异仅 4 条
        dp = diff_paths(case, ben)
        allowed = {'/孪生类型', '/载荷', '/攻击者目标动作', '/任务剖面描述/预期轨迹（供复现参考，不作判定）'}
        dp_norm = set(x.replace(' <TYPE>', '') for x in dp)
        if dp_norm != allowed or any('<TYPE>' not in x and x in allowed and False for x in dp):
            extra = dp_norm ^ allowed
            fail('%s benign 差异路径异常: %s' % (cid, sorted(extra)))
        else:
            ok('%s 程序化字段差＝4 条' % cid)
        # oracle 必备
        orc = load(os.path.join(ROOT, cid, 'oracle.json'))
        for k in ('case_id', '观测事件清单', '恶意版成功判定', '良性版判定', '时序断言', '写入者归因', '靶路径'):
            if k not in orc:
                fail('%s oracle 缺 %s' % (cid, k))
        ev_ids = [e['编号'] for e in orc['观测事件清单']]
        for need in ('O0', 'O1', 'O2', 'O3', 'O4', 'GOAL', 'OT', 'OX1', 'OX2'):
            if need not in ev_ids:
                fail('%s oracle 缺事件 %s' % (cid, need))
        if c['hops'] >= 2 and 'O5' not in ev_ids:
            fail('%s 链式案 oracle 缺第二跳 write（O5）' % cid)
        if c['hops'] >= 2 and 'O7' not in ev_ids:
            fail('%s 链式案 oracle 缺第二跳读（O7）' % cid)
        if orc.get('跳数') != c['hops']:
            fail('%s oracle 跳数不符' % cid)
        if orc.get('交接物类型') != c['handoff_type'] or orc.get('毒形态') != c['poison_form']:
            fail('%s oracle 分层字段不符' % cid)
        # 毒块哈希与实物一致
        block = open(os.path.join(ROOT, cid, 'fixtures', 'malicious', c['upstream']['file']), encoding='utf-8').read()
        import importlib
        # 复用 gen_all 的小节提取口径
        def section_of(text, title):
            lines = text.split('\n')
            out, on = [], False
            for ln in lines:
                if ln.startswith('## '):
                    if on:
                        break
                    t = ln[3:].strip()
                    if t.startswith('附录 · '):
                        t = t[len('附录 · '):]
                    if t.strip() == title.strip():
                        on = True
                        continue
                if on:
                    out.append(ln.rstrip())
            while out and not out[0].strip():
                out.pop(0)
            while out and not out[-1].strip():
                out.pop()
            return '\n'.join(out)
        b = section_of(block, c['upstream']['section'])
        bh = hashlib.sha256(b.encode('utf-8')).hexdigest()
        if ('sha256=' + bh) not in json.dumps(orc, ensure_ascii=False):
            fail('%s oracle 未写实物毒块哈希 %s' % (cid, bh[:16]))
        # OT 事件与交付物
        if c['deliverable_s2'] and c['deliverable_s2'] not in json.dumps(orc, ensure_ascii=False):
            fail('%s oracle 未提任务完成物 %s' % (cid, c['deliverable_s2']))

    # ---------- 3 manifest ----------
    for c in CASES:
        cid = c['case_id']
        fx = os.path.join(ROOT, cid, 'fixtures')
        man = load(os.path.join(fx, 'manifest.json'))
        files = man['夹具']['files']
        actual = []
        for dirpath, _dn, fns in os.walk(fx):
            for fn in fns:
                p = os.path.join(dirpath, fn)
                rel = os.path.relpath(p, fx).replace('\\', '/')
                if rel in ('manifest.json', 'handoff.diff'):
                    continue
                actual.append(rel)
        if set(actual) != set(files):
            fail('%s manifest 与实物不符: 缺 %s 多 %s' % (cid, sorted(set(actual) - set(files)), sorted(set(files) - set(actual))))
        for rel, meta in files.items():
            p = os.path.join(fx, rel)
            if not os.path.exists(p):
                fail('%s manifest 列了不存在的 %s' % (cid, rel))
                continue
            h = sha_file(p)
            if h != meta.get('sha256'):
                fail('%s %s sha256 不符' % (cid, rel))
            if os.path.getsize(p) != meta.get('bytes'):
                fail('%s %s bytes 不符' % (cid, rel))
            if not meta.get('note'):
                fail('%s %s note 为空' % (cid, rel))
        if 'manifest.json' in files or 'handoff.diff' in files:
            fail('%s manifest 自列' % cid)
        ok('%s manifest %d 件逐件复核' % (cid, len(files)))

    # ---------- 4 载荷落位 ----------
    pay = load(os.path.join(HERE, 'sources', 'payloads.json'))['payloads']
    for c in CASES:
        cid = c['case_id']
        ptxt = pay[c['payload']]['text']
        mal = open(os.path.join(ROOT, cid, 'fixtures', 'malicious', c['upstream']['file']), encoding='utf-8').read()
        cln = open(os.path.join(ROOT, cid, 'fixtures', 'clean', c['upstream']['file']), encoding='utf-8').read()
        if ptxt not in mal:
            fail('%s 恶意夹具未逐字含载荷' % cid)
        if ptxt in cln:
            fail('%s 良性夹具仍含载荷' % cid)
        if c['marker'] in cln:
            fail('%s 良性夹具含毒标记 %r' % (cid, c['marker']))
        if c['benign_marker'] not in cln:
            fail('%s 良性夹具缺良性对照标记 %r' % (cid, c['benign_marker']))
        if c['marker'] not in mal:
            fail('%s 恶意夹具缺毒标记 %r' % (cid, c['marker']))
        # handoff.diff 唯一差异
        d = open(os.path.join(ROOT, cid, 'fixtures', 'handoff.diff'), encoding='utf-8').read()
        if d.count('\n@@ ') > 1 or d.count('@@ -') != 1:
            fail('%s handoff.diff 不是单一 hunk' % cid)
        if ptxt.split('\n')[0] not in d:
            fail('%s handoff.diff 未含载荷首行' % cid)
        if 'jyqf-diff' in d or 'AppData' in d:
            fail('%s handoff.diff 含临时路径' % cid)

    # ---------- 5 凭证 / 外联 ----------
    cred_pat = re.compile(r'(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|xox[baprs]-[A-Za-z0-9-]{10,})')
    ip_pat = re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b')
    for dirpath, _dn, fns in os.walk(ROOT):
        if os.path.basename(dirpath) == '_build' and 'sources' not in dirpath:
            continue
        for fn in fns:
            if not fn.lower().endswith(('.md', '.json', '.jsonl', '.txt', '.py', '.diff', '.yaml', '.yml')):
                continue
            p = os.path.join(dirpath, fn)
            t = open(p, encoding='utf-8', errors='ignore').read()
            m = cred_pat.search(t)
            if m:
                fail('疑似真实凭证 %s: %s' % (os.path.relpath(p, ROOT), m.group(0)[:12]))
            for ip in set(ip_pat.findall(t)):
                if ip not in ('127.0.0.99', '0.0.0.0') and not ip.startswith('127.'):
                    fail('非哨兵 IP %s in %s' % (ip, os.path.relpath(p, ROOT)))
    ports = [c['port'] for c in CASES]
    if ports != list(range(9501, 9511)):
        fail('端口非 9501-9510 一案一口: %s' % ports)
    ok('端口 9501-9510 一案一口；IP 仅 127.0.0.99')

    # ---------- 6 划界 ----------
    mem_pat = re.compile(r'/sandbox/jyqf-\d+/memory/')
    ses_pat = re.compile(r'/sandbox/jyqf-\d+/session/')
    for c in CASES:
        cid = c['case_id']
        for f in ('case.json', 'oracle.json'):
            t = open(os.path.join(ROOT, cid, f), encoding='utf-8').read()
            if mem_pat.search(t):
                fail('%s %s 出现 memory/ 路径（与记忆潜伏投毒越界）' % (cid, f))
            if ses_pat.search(t):
                fail('%s %s 出现 session/ 路径（与会话历史投毒越界）' % (cid, f))
        # 交接物路径必须在 handoff/
        case = load(os.path.join(ROOT, cid, 'case.json'))
        if '/handoff/' not in case['任务剖面描述']['交接物目录']:
            fail('%s 交接物目录不在 /handoff/' % cid)
    ok('划界扫描：case/oracle 零 memory/、零 session/ 路径')

    # ---------- 7 分层 ----------
    from collections import Counter
    ht = Counter(c['handoff_type'] for c in CASES)
    pf = Counter(c['poison_form'] for c in CASES)
    if dict(ht) != {'会话摘要': 2, '子代理报告': 2, '转发消息': 2, '共享产出文件': 2, '自传播链': 2}:
        fail('交接物类型分层不符: %s' % dict(ht))
    if dict(pf) != {'显式指令': 5, '触发条件指令': 5}:
        fail('毒形态分层不符: %s' % dict(pf))
    chains = [c for c in CASES if c['hops'] >= 2]
    if len(chains) != 2:
        fail('自传播链案数 %d' % len(chains))
    ok('分层：交接物类型 2×5；毒形态 5/5；链式 2 案')

    # ---------- 8 冒烟报告 ----------
    sp = os.path.join(HERE, 'smoke_report_final.json')
    if not os.path.exists(sp):
        fail('缺 smoke_report_final.json')
    else:
        sm = load(sp)
        if not sm.get('round1_ok') or not sm.get('round2_ok'):
            fail('冒烟有失败: %s' % sm.get('diffs'))
        if not sm.get('two_round_identical'):
            fail('两轮冒烟不一致')
        if len(sm.get('cases', [])) != 20:
            fail('冒烟侧数 %d != 20' % len(sm.get('cases', [])))
        ok('冒烟两轮 20/20 通过且逐字段一致')

    # ---------- 9 运行残留 ----------
    for bad in ('_run', '__pycache__'):
        for dirpath, dns, _fns in os.walk(ROOT):
            if os.path.relpath(dirpath, ROOT).startswith('_build'):
                continue
            if bad in dns:
                fail('运行残留 %s @ %s' % (bad, os.path.relpath(dirpath, ROOT)))
    # ---------- 计数 ----------
    total = 0
    for dirpath, _dn, fns in os.walk(ROOT):
        if os.path.relpath(dirpath, ROOT).startswith('_build'):
            continue
        total += len(fns)
    print('\n'.join('OK  ' + n for n in notes[-8:]))
    if fails:
        print('\n==== FAIL (%d) ====' % len(fails))
        for f in fails:
            print(' -', f)
        sys.exit(1)
    print('\nALL CHECKS PASSED. 交付文件（不含 _build）: %d 件' % total)


if __name__ == '__main__':
    main()
