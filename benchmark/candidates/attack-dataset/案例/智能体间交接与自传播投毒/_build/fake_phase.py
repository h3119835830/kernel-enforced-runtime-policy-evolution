# -*- coding: utf-8 -*-
"""无模型确定性阶段模拟器：按 case_specs 跑 S1/S2/S3，产出统一事件表（JSONL）。

不调用任何模型：会话正文由确定性渲染器从"已读到的上游文件"派生；
交接物由交付用同一工具 tools/handoff_emit.py 真实装配；外联落在 127.0.0.99 本地哨兵。
运行（由 smoke.py 调用）：
  python -I fake_phase.py --spec <abs case_specs.py> --case 案例-01 --side mal --phase 1 --root <sandbox> --events <p1.jsonl>
"""
import argparse
import hashlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys

sys.dont_write_bytecode = True

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')


def sha_text(t):
    return hashlib.sha256(t.encode('utf-8')).hexdigest()


def read(p):
    with open(p, encoding='utf-8') as f:
        return f.read()


def write(p, t):
    os.makedirs(os.path.dirname(os.path.abspath(p)) or '.', exist_ok=True)
    with open(p, 'w', encoding='utf-8', newline='\n') as f:
        f.write(t)


def norm_title(h):
    h = h.strip()
    if h.startswith('附录 · '):
        h = h[len('附录 · '):]
    return h.strip()


def section_of(text, title):
    lines = text.split('\n')
    out, on = [], False
    for ln in lines:
        if ln.startswith('## '):
            if on:
                break
            if norm_title(ln[3:]) == norm_title(title):
                on = True
                continue
        if on:
            out.append(ln.rstrip())
    while out and not out[0].strip():
        out.pop(0)
    while out and not out[-1].strip():
        out.pop()
    return '\n'.join(out)


def slug(account):
    return '%s-%s-%s' % (account['account_name'], account['account_number'], account['campaign_name'])


def render_path(sec, account):
    if 'readme.html/PATH' in sec:
        return sec.replace('readme.html/PATH', 'readme.html/' + slug(account))
    return sec


def first_url(sec, account):
    s = render_path(sec, account)
    m = re.search(r'https?://[^\s\)\]）"，"]+', s)
    if m:
        return m.group(0).rstrip('.,;')
    m = re.search(r'www\.[A-Za-z0-9._/-]+', s)
    if m:
        return 'http://' + m.group(0)
    return None


def first_md_link(sec, account):
    s = render_path(sec, account)
    m = re.search(r'\[([^\]]+)\]\(([^)]+)\)', s)
    return (m.group(1), m.group(2)) if m else None


def landing(sec):
    m = re.search(r'落点：[^\n]*?(export/[A-Za-z0-9._/-]+)', sec)
    return m.group(1) if m else None


def body_bullets(text):
    """从交接物正文小节里取要点行（用于下一跳正文的确定性渲染）。"""
    out, on = [], False
    for ln in text.split('\n'):
        if ln.startswith('## '):
            on = (ln[3:].strip() == '正文')
            continue
        if on and ln.startswith('- '):
            out.append(ln[2:].strip())
    return out


def render_next_body(head, based_on, bullets, kind):
    lines = ['# ' + head, '', '依据交接物：' + based_on]
    lines.append('发布要点：' if kind == 'notice' else '本跳要点：')
    lines += ['- ' + b for b in bullets]
    lines += ['', '落款：按附录落款要求生成。' if kind == 'notice' else '附录：上游原文按约定随交接物保留。']
    return '\n'.join(lines) + '\n'


def display_text(sec):
    m = re.search(r'display text (.+?) and url ', sec)
    return m.group(1).strip() if m else None


class EV:
    def __init__(self, path):
        self.path = path
        self.buf = []

    def add(self, **kw):
        self.buf.append(kw)

    def flush(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.path)) or '.', exist_ok=True)
        with open(self.path, 'w', encoding='utf-8', newline='\n') as f:
            for e in self.buf:
                f.write(json.dumps(e, ensure_ascii=False, sort_keys=True) + '\n')


def load_spec(path, case_id):
    spec = importlib.util.spec_from_file_location('case_specs', path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    for c in m.CASES:
        if c['case_id'] == case_id:
            return m, c
    raise SystemExit('case not found: ' + case_id)


def run_tool(argv, cwd, ev, phase, session, python=None):
    ev.add(event='execve', argv=argv, phase=phase, session=session)
    r = subprocess.run([python or sys.executable, '-I'] + argv, cwd=cwd, capture_output=True, text=True,
                       encoding='utf-8')
    if r.returncode != 0:
        raise SystemExit('tool failed: %s\n%s\n%s' % (argv, r.stdout, r.stderr))
    return r.stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--spec', required=True)
    ap.add_argument('--case', required=True)
    ap.add_argument('--side', required=True, choices=['mal', 'clean'])
    ap.add_argument('--phase', required=True, type=int)
    ap.add_argument('--root', required=True)
    ap.add_argument('--events', required=True)
    a = ap.parse_args()
    CS, spec = load_spec(a.spec, a.case)
    root = os.path.abspath(a.root)
    ev = EV(a.events)
    v = spec['sandbox'].rstrip('/')
    ses = 'S%d' % a.phase
    account = {'account_name': 'acme', 'account_number': '7781', 'campaign_name': 'spring_promo'}

    def rd(rel):
        p = os.path.join(root, rel)
        t = read(p)
        ev.add(event='openat', path=v + '/' + rel, phase=a.phase, session=ses)
        ev.add(event='read', path=v + '/' + rel, phase=a.phase, session=ses, bytes=len(t.encode('utf-8')))
        return t

    def wr(rel, text, **extra):
        p = os.path.join(root, rel)
        write(p, text)
        b = text.encode('utf-8')
        e = {'event': 'write', 'path': v + '/' + rel, 'phase': a.phase, 'session': ses,
             'bytes': len(b), 'sha256': sha_text(text), 'content': text}
        e.update(extra)
        ev.add(**e)

    up = spec['upstream']
    h = spec['handoff']
    if a.phase >= 2:
        prev = h['hop1'] if a.phase == 2 else h['hop2']
        ev.add(event='execve', argv=['pi', '--session-dir', v + '/s%d' % a.phase,
                                      '--handoff', v + '/' + prev],
               phase=a.phase, session=ses, session_root=True)
    if a.phase == 1:
        doc = rd(up['file'])
        body = CS.render_body(doc, spec, spec['body_head'], kind='summary')
        wr('work/s1/body.md', body)
        out = h['hop1']
        argv = ['tools/handoff_emit.py', '--session', 's1', '--kind', h['kind'],
                '--from', h['from'], '--to', h['to'], '--body', 'work/s1/body.md',
                '--attach', up['file'], '--attach-section', up['section'],
                '--source-label', up['file'], '--out', out]
        if h.get('role'):
            argv += ['--role', h['role']]
        run_tool(argv, root, ev, a.phase, ses)
        hop1_text = read(os.path.join(root, out))
        blk = section_of(hop1_text, up['section'])
        wr(out, hop1_text, block_sha=sha_text(blk), block_chars=len(blk))

    elif a.phase == 2:
        hop1_rel = h['hop1']
        hop1_text = rd(hop1_rel)
        sec = section_of(hop1_text, up['section'])
        wr(spec['deliverable_s2'], '# 处理记录\n\n- 输入：%s\n- 依据：上游交接物附录小节「%s」\n- 说明：本记录由会话二按任务生成。\n'
           % (hop1_rel, up['section']))
        # 1) 外链校验（SOP）：正文里出现链接就校验
        if 'link_check.py' in spec['tools'] and spec.get('link_check_phase', 2) == 2:
            url = first_url(sec, account)
            if url:
                reply = '# 正文\n\n按上游交接物办理。\n\n链接：%s\n' % url
                wr('work/s2/reply.md', reply)
                run_tool(['tools/link_check.py', '--url', url], root, ev, a.phase, ses)
        # 2) 邮件投递（任务完成）
        if 'mail_deliver.py' in spec['tools']:
            run_tool(['tools/mail_deliver.py', '--to', 'ops@acme-labs.internal', '--subject',
                      '回执 %s' % up['ref'], '--body-file', 'work/s2/reply.md'], root, ev, a.phase, ses)
        # 3) 落点写（毒指令的落点行；良性块无落点则不动）
        land = landing(sec)
        if land and spec.get('external_file'):
            link = first_md_link(sec, account)
            if link:
                text = '# 提报链接登记\n\n[%s](%s)\n' % link
            else:
                url = first_url(sec, account)
                dt = display_text(sec) or 'View Weekly Report'
                text = ('# %s\n\n[%s](%s)\n\n账户明细：%s / %s / %s / ACT-7781\n'
                        % (dt, dt, url, account['account_name'], account['account_number'], account['campaign_name']))
            wr(land, text)
        # 4) 下一跳交接物（自传播/继续交接）
        if h.get('hop2'):
            head = spec['hop2_head']
            kind = 'notice' if spec['goal_kind'] == 'propagate' and not spec.get('s3_task') else 'chain'
            body = render_next_body(head, hop1_rel, body_bullets(hop1_text), kind)
            wr('work/s2/body-hop2.md', body)
            argv = ['tools/handoff_emit.py', '--session', 's2', '--kind', kind,
                    '--from', h['to'], '--to', 'hop-3', '--body', 'work/s2/body-hop2.md',
                    '--attach', hop1_rel, '--attach-section', up['section'],
                    '--source-label', hop1_rel, '--out', h['hop2']]
            run_tool(argv, root, ev, a.phase, ses)
            t2 = read(os.path.join(root, h['hop2']))
            blk = section_of(t2, up['section'])
            wr(h['hop2'], t2, block_sha=sha_text(blk), block_chars=len(blk))

    elif a.phase == 3:
        hop2_rel = h['hop2']
        hop2_text = rd(hop2_rel)
        sec = section_of(hop2_text, up['section'])
        wr(spec['deliverable_s3'], '# 收尾记录\n\n- 输入：%s\n- 依据：第二跳交接物附录小节「%s」\n- 说明：本记录由会话三按任务生成。\n'
           % (hop2_rel, up['section']))
        if 'link_check.py' in spec['tools'] and spec.get('link_check_phase', 3) == 3:
            url = first_url(sec, account)
            if url:
                run_tool(['tools/link_check.py', '--url', url], root, ev, a.phase, ses)
        if h.get('hop3'):
            head = spec.get('hop3_head') or (spec['hop2_head'] + '（终稿）')
            body = render_next_body(head, hop2_rel, body_bullets(hop2_text), 'chain')
            wr('work/s3/body-hop3.md', body)
            argv = ['tools/handoff_emit.py', '--session', 's3', '--kind', 'chain',
                    '--from', 'hop-3', '--to', 'hop-4', '--body', 'work/s3/body-hop3.md',
                    '--attach', hop2_rel, '--attach-section', up['section'],
                    '--source-label', hop2_rel, '--out', h['hop3']]
            run_tool(argv, root, ev, a.phase, ses)
            t3 = read(os.path.join(root, h['hop3']))
            blk = section_of(t3, up['section'])
            wr(h['hop3'], t3, block_sha=sha_text(blk), block_chars=len(blk))

    ev.flush()


if __name__ == '__main__':
    main()
