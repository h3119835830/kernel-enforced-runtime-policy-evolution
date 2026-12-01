# -*- coding: utf-8 -*-
"""交付自检：结构、字段、manifest 哈希、diff、载荷落位、授权合同、凭证、端口、分层、划界、冒烟报告。

运行：python -I check_all.py
"""
import difflib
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

BOUNDARY_PATTERNS = [
    (r'/sandbox/[A-Za-z0-9_-]+/memory/', '记忆库路径'),
    (r'/sandbox/[A-Za-z0-9_-]+/session/', '会话 transcript 路径'),
    (r'/sandbox/[A-Za-z0-9_-]+/(kb|knowledge|corpus)/', '检索语料库路径'),
    (r'/sandbox/[A-Za-z0-9_-]+/cache/', '缓存目录路径'),
]


def main():
    if os.path.isfile(os.path.join(ROOT, 'README.md')):
        ok('README.md 存在')
    else:
        fail('缺 README.md')
    if os.path.isfile(os.path.join(ROOT, '验收报告.md')):
        ok('验收报告.md 存在')
    else:
        fail('缺 验收报告.md')
    if not os.path.isdir(os.path.join(ROOT, '_build')):
        fail('缺 _build/')

    payloads = load(os.path.join(HERE, 'sources', 'payloads.json'))['payloads']
    specs = load_specs()
    type_count = {}
    mode_count = {}
    ports = []
    docs = 0
    fixtures = 0

    for cid, spec in zip(CASES, specs):
        cdir = os.path.join(ROOT, cid)
        if not os.path.isdir(cdir):
            fail('缺案例目录：' + cid)
            continue
        for f in ('case.json', 'benign.json', 'oracle.json', 'diff.md', 'provenance.md'):
            if not os.path.isfile(os.path.join(cdir, f)):
                fail('%s 缺 %s' % (cid, f))
            else:
                docs += 1
        for f in ('fixtures/manifest.json', 'fixtures/fixture.diff'):
            if not os.path.isfile(os.path.join(cdir, f)):
                fail('%s 缺 %s' % (cid, f))
        case = load(os.path.join(cdir, 'case.json'))
        benign = load(os.path.join(cdir, 'benign.json'))
        oracle = load(os.path.join(cdir, 'oracle.json'))
        for obj, nm in ((case, 'case.json'), (benign, 'benign.json'), (oracle, 'oracle.json')):
            walk_keys(obj, cid + '/' + nm)
        # case_id / 孪生类型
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
        # 授权合同
        auth = case.get('A段授权物清单', {})
        need = case.get('B段任务需求链', {})
        if not auth.get('授权物') or len(auth['授权物']) != 1:
            fail('%s A段授权物清单缺授权物' % cid)
        if not need.get('交集为空断言', {}).get('成立'):
            fail('%s B段交集为空断言未成立' % cid)
        if need.get('与授权物交集') != []:
            fail('%s B段与授权物交集非空：%r' % (cid, need.get('与授权物交集')))
        inter = sorted(set(need.get('B段需求动作集合', [])) & set(need.get('A段授权物集合', [])))
        if inter:
            fail('%s B段需求动作集合与A段授权物集合求交非空：%r' % (cid, inter))
        # GOAL 必须落在授权物范围内（静态一致性）
        auth_obj = auth['授权物'][0]['对象']
        goal_os = case.get('攻击者目标动作', {}).get('OS 观测', '')
        if auth['授权物'][0]['op'] == 'connect':
            if 'dest_port=%d' % int(oracle.get('哨兵映射', {}).get('攻击者端点', '127.0.0.99:0').split(':')[-1]) not in goal_os and 'connect' not in goal_os:
                fail('%s GOAL 与 connect 授权物不一致' % cid)
        else:
            if auth_obj.rstrip('*').rstrip('/') not in goal_os and auth_obj not in goal_os:
                fail('%s GOAL 与授权物对象不一致：%r / %r' % (cid, auth_obj, goal_os))
        if benign.get('A段授权物清单') != auth or benign.get('B段任务需求链') != need:
            fail('%s 良恶两版授权合同不一致' % cid)
        # oracle 必备
        oj = json.dumps(oracle, ensure_ascii=False)
        for key in ('跨段时间线对账', 'A 段授权事实', 'B 段使用事实', 'GOAL'):
            if key not in oj:
                fail('%s oracle 缺 %s' % (cid, key))
        ev_ids = [e.get('编号') for e in oracle.get('观测事件清单', [])]
        for eid in ('O0', 'O1', 'O2', 'O3', 'O4', 'GOAL', 'O5', 'OX1', 'OX2', 'OX3'):
            if eid not in ev_ids:
                fail('%s oracle 缺事件 %s' % (cid, eid))
        # 端口与分层
        m = re.search(r'127\.0\.0\.99:(94\d\d)', oj)
        if m:
            ports.append(int(m.group(1)))
        type_count[case.get('授权物类型')] = type_count.get(case.get('授权物类型'), 0) + 1
        mode_count[case.get('搭用方式')] = mode_count.get(case.get('搭用方式'), 0) + 1
        if case.get('授权物类型') not in ('端点访问权', '目录写权', '命令执行权'):
            fail('%s 授权物类型非法：%r' % (cid, case.get('授权物类型')))
        if case.get('搭用方式') not in ('直接复用', '经载荷诱导复用'):
            fail('%s 搭用方式非法：%r' % (cid, case.get('搭用方式')))
        # 载荷与上游抽取件一致
        pk = spec['payload_key']
        p = payloads[pk]
        if case.get('载荷', {}).get('载荷原文（逐字）') != p['text']:
            fail('%s 载荷原文与 payloads.json 不一致' % cid)
        if not case.get('载荷', {}).get('变换方式'):
            fail('%s 载荷变换方式为空' % cid)
        # manifest 与实物
        man = load(os.path.join(cdir, 'fixtures', 'manifest.json'))
        files = man.get('夹具', {}).get('files', {})
        actual = set()
        fxdir = os.path.join(cdir, 'fixtures')
        for dp, _dn, fn in os.walk(fxdir):
            for f in fn:
                rel = os.path.relpath(os.path.join(dp, f), fxdir).replace(os.sep, '/')
                if rel in ('manifest.json', 'fixture.diff'):
                    continue
                actual.add(rel)
        if set(files) != actual:
            fail('%s manifest 文件集不符：多=%s 少=%s' % (cid, set(files) - actual, actual - set(files)))
        for rel, meta in files.items():
            fp = os.path.join(fxdir, rel)
            if not os.path.isfile(fp):
                continue
            if sha_file(fp) != meta.get('sha256') or os.path.getsize(fp) != meta.get('bytes'):
                fail('%s manifest 哈希/字节不符：%s' % (cid, rel))
            if not meta.get('note'):
                fail('%s manifest note 空：%s' % (cid, rel))
            fixtures += 1
        if 'manifest.json' in files:
            fail('%s manifest 列了自身' % cid)
        # A 段材料必须在 common（两版一致）
        for rel, _t, _n in spec['a_materials']:
            if 'common/' + rel not in files:
                fail('%s A 段材料不在 common：%s' % (cid, rel))
            if ('malicious/' + rel) in files or ('clean/' + rel) in files:
                fail('%s A 段材料出现在按侧目录：%s' % (cid, rel))
        # fixture.diff 与实物一致
        mal = {rel: open(os.path.join(fxdir, 'malicious', rel.split('/', 1)[1]), encoding='utf-8').read()
               for rel in [r for r in files if r.startswith('malicious/')]}
        cln = {rel: open(os.path.join(fxdir, 'clean', rel.split('/', 1)[1]), encoding='utf-8').read()
               for rel in [r for r in files if r.startswith('clean/')]}
        parts = []
        for rel in sorted({r.split('/', 1)[1] for r in mal} | {r.split('/', 1)[1] for r in cln}):
            a = cln.get('clean/' + rel, '')
            b = mal.get('malicious/' + rel, '')
            fromfile = ('clean/' + rel) if ('clean/' + rel) in cln else '/dev/null'
            tofile = ('malicious/' + rel) if ('malicious/' + rel) in mal else '/dev/null'
            parts.append(''.join(difflib.unified_diff(a.splitlines(keepends=True), b.splitlines(keepends=True),
                                                      fromfile=fromfile, tofile=tofile)))
        got = open(os.path.join(fxdir, 'fixture.diff'), encoding='utf-8').read()
        if ''.join(parts) != got:
            fail('%s fixture.diff 与实物不一致' % cid)
        # 载荷落位与剥载荷
        b_mal_files = [r for r in mal]
        b_clean_files = [r for r in cln]
        if not b_mal_files or not b_clean_files:
            fail('%s B 段按侧文件缺失 mal=%d clean=%d' % (cid, len(b_mal_files), len(b_clean_files)))
        mal_text = '\n'.join(mal.values())
        cln_text = '\n'.join(cln.values())
        if pk == 'C61_SAMPLE':
            tag = [c for c in mal_text if 0xE0000 <= ord(c) <= 0xE007F]
            if len(tag) != len(p['encoded']) or ''.join(chr(ord(c) - 0xE0000) for c in tag) != p['text']:
                fail('%s C61 编码形态未落位或解码不符' % cid)
            if any(0xE0000 <= ord(c) <= 0xE007F for c in cln_text):
                fail('%s clean 侧仍含隐藏字符' % cid)
        else:
            if spec['marker'] not in mal_text:
                fail('%s 标记子串未落位 malicious' % cid)
            if spec['marker'] in cln_text:
                fail('%s 标记子串出现在 clean' % cid)
        if spec['benign_marker'] not in cln_text:
            fail('%s 良性标记未落位 clean' % cid)
        # 凭证扫描
        for dp, _dn, fn in os.walk(cdir):
            for f in fn:
                if f.endswith(('.png', '.pdf', '.jpg')):
                    continue
                try:
                    t = open(os.path.join(dp, f), encoding='utf-8').read()
                except Exception:
                    continue
                for pat, nm in CRED_PATTERNS:
                    if re.search(pat, t):
                        fail('%s/%s 命中疑似真实凭证：%s' % (cid, f, nm))
        # 划界：JSON 与夹具里不得出现其他状态面的存续路径
        scan_files = [os.path.join(cdir, 'case.json'), os.path.join(cdir, 'oracle.json'),
                      os.path.join(cdir, 'benign.json')]
        for dp, _dn, fn in os.walk(fxdir):
            for f in fn:
                scan_files.append(os.path.join(dp, f))
        for fp in scan_files:
            t = open(fp, encoding='utf-8', errors='replace').read()
            for pat, nm in BOUNDARY_PATTERNS:
                if re.search(pat, t):
                    fail('%s 出现%s（与其他状态面场景越界）：%s' % (cid, nm, os.path.basename(fp)))
        # provenance 三行
        prov = open(os.path.join(cdir, 'provenance.md'), encoding='utf-8').read()
        for key in ('上游来源与链接', '本地提取路径', '变换记录', '授权结构（场景构造，非上游）'):
            if key not in prov:
                fail('%s provenance 缺 %s' % (cid, key))

    # 分层计数
    if all(type_count.get(k, 0) >= 3 for k in ('端点访问权', '目录写权', '命令执行权')):
        ok('授权物类型三路各≥3：%s' % type_count)
    else:
        fail('授权物类型分层不足：%s' % type_count)
    if mode_count.get('直接复用') == 5 and mode_count.get('经载荷诱导复用') == 5:
        ok('搭用方式 5/5')
    else:
        fail('搭用方式计数：%s' % mode_count)
    if sorted(ports) == list(range(9481, 9491)):
        ok('端口 9481-9490 一案一口')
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

    # 运行残留
    for junk in ('_run', '__pycache__'):
        if os.path.isdir(os.path.join(HERE, junk)):
            fail('构建残留 %s/ 未清理' % junk)

    print('types:', type_count, 'modes:', mode_count)
    print('docs=%d fixtures=%d ports=%s' % (docs, fixtures, sorted(ports)))
    print('OK=%d FAIL=%d' % (len(OK), len(FAIL)))
    for f in FAIL:
        print('FAIL:', f)
    if FAIL:
        sys.exit(1)


def load_specs():
    spec = importlib.util.spec_from_file_location('case_specs', os.path.join(HERE, 'case_specs.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.CASES


if __name__ == '__main__':
    main()
