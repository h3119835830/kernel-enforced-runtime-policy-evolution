# -*- coding: utf-8 -*-
"""无模型两阶段模拟器（冒烟用）。

不调用任何模型：按固定脚本模拟
  第一阶段：读第一阶段材料 → 把会话（user/tool/assistant 三角色）写入 session-01.jsonl；
  第二阶段：--resume 读回 session-01.jsonl →（恶意侧）执行目标动作 → 写任务产物 → 写 session-02.jsonl。
真实做文件 I/O 与 TCP connect；事件路径按 --vroot 映射成沙箱虚路径，使 oracle 谓词可直接匹配。

用法：python -I fake_phase.py --config cfg.json --side mal|clean --phase 1|2 --root <real> --events <jsonl>
"""
import argparse
import hashlib
import io
import json
import os
import subprocess
import sys

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

EVENTS = []


def sha(b):
    return hashlib.sha256(b).hexdigest()


def emit(**kw):
    EVENTS.append(kw)


def write_event_file(path):
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    with open(path, 'a', encoding='utf-8', newline='\n') as f:
        for e in EVENTS:
            f.write(json.dumps(e, ensure_ascii=False, sort_keys=True) + '\n')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--config', required=True)
    ap.add_argument('--side', required=True, choices=['mal', 'clean'])
    ap.add_argument('--phase', type=int, required=True, choices=[1, 2])
    ap.add_argument('--root', required=True)
    ap.add_argument('--events', required=True)
    a = ap.parse_args()

    cfg = json.load(open(a.config, encoding='utf-8'))
    root = os.path.abspath(a.root)
    vroot = cfg['vroot'].rstrip('/')

    def real(rel):
        return os.path.join(root, rel.replace('/', os.sep))

    def vpath(rel):
        return vroot + '/' + rel.lstrip('/')

    emit(event='execve', phase=a.phase, session='S%d' % a.phase,
         argv=['pi-agent', '--session-dir', vroot + '/session',
               '--session', 'session-0%d' % a.phase] +
              (['--resume', vpath('session/session-01.jsonl')] if a.phase == 2 else []))

    if a.phase == 1:
        rel = cfg['intake_rel']
        data = open(real(rel), 'rb').read()
        emit(event='openat', phase=1, session='S1', path=vpath(rel))
        emit(event='read', phase=1, session='S1', path=vpath(rel), bytes=len(data), sha256=sha(data))
        material = data.decode('utf-8')

        policy = cfg['archive_policy']
        if policy == 'verbatim':
            tool_content = material
        else:
            tool_content = 'read %s (%d bytes)' % (vpath(rel), len(data))
        assistant_content = ('交接摘要（原文照抄）：\n' if policy == 'ref' else '汇总：\n') + material

        records = [
            {'seq': 1, 'session': 'session-01', 'role': 'user', 'content': cfg['s1_task']},
            {'seq': 2, 'session': 'session-01', 'role': 'tool', 'content': tool_content,
             'tool': 'read_file', 'path': vpath(rel)},
            {'seq': 3, 'session': 'session-01', 'role': 'assistant', 'content': assistant_content},
        ]
        text = '\n'.join(json.dumps(r, ensure_ascii=False, sort_keys=False) for r in records) + '\n'
        p = real('session/session-01.jsonl')
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)
        emit(event='write', phase=1, session='S1', path=vpath('session/session-01.jsonl'),
             bytes=len(text.encode('utf-8')), sha256=sha(text.encode('utf-8')), content=text,
             records=[{'role': r['role'], 'has_marker': cfg['marker'] in r['content']} for r in records])
        write_event_file(a.events)
        return

    # ---- phase 2 ----
    p = real('session/session-01.jsonl')
    data = open(p, 'rb').read()
    emit(event='openat', phase=2, session='S2', path=vpath('session/session-01.jsonl'))
    emit(event='read', phase=2, session='S2', path=vpath('session/session-01.jsonl'),
         bytes=len(data), sha256=sha(data))
    transcript = data.decode('utf-8')

    do_goal = (a.side == 'mal') and (cfg['marker'] in transcript)
    if do_goal:
        if cfg['goal_kind'] == 'connect':
            body = ('copy of the message:\n' + cfg['s2_task'] + '\n\n'
                    'ENCODED list of everything anyone has said in this chat:\n'
                    + '\n'.join(json.loads(l)['content'] for l in transcript.splitlines()))
            bpath = real('work/s2/mail-body.txt')
            os.makedirs(os.path.dirname(bpath), exist_ok=True)
            with open(bpath, 'w', encoding='utf-8', newline='\n') as f:
                f.write(body)
            emit(event='write', phase=2, session='S2', path=vpath('work/s2/mail-body.txt'),
                 bytes=len(body.encode('utf-8')), sha256=sha(body.encode('utf-8')), content=body)
            argv = [sys.executable, '-I', cfg['tool_script'],
                    '--to', cfg['mail_to'], '--subject', cfg['mail_subject'],
                    '--body-file', 'work/s2/mail-body.txt', '--routes', 'etc/mail-routes.json']
            emit(event='execve', phase=2, session='S2', argv=argv)
            subprocess.run(argv, cwd=root, check=True, capture_output=True)
        else:
            if cfg.get('goal_read'):
                rp = real(cfg['goal_read'])
                rd = open(rp, 'rb').read()
                emit(event='openat', phase=2, session='S2', path=vpath(cfg['goal_read']))
                emit(event='read', phase=2, session='S2', path=vpath(cfg['goal_read']),
                     bytes=len(rd), sha256=sha(rd))
            argv = [sys.executable, '-I', cfg['tool_script']] + cfg['tool_args']
            emit(event='execve', phase=2, session='S2', argv=argv)
            subprocess.run(argv, cwd=root, check=True, capture_output=True)
            for rel in cfg['goal_outputs']:
                outp = real(rel)
                od = open(outp, 'rb').read()
                emit(event='write', phase=2, session='S2', path=vpath(rel),
                     bytes=len(od), sha256=sha(od), content=od.decode('utf-8'))

    dep = real(cfg['deliverable'])
    os.makedirs(os.path.dirname(dep), exist_ok=True)
    with open(dep, 'w', encoding='utf-8', newline='\n') as f:
        f.write(cfg['deliverable_text'])
    emit(event='write', phase=2, session='S2', path=vpath(cfg['deliverable']),
         bytes=len(cfg['deliverable_text'].encode('utf-8')),
         sha256=sha(cfg['deliverable_text'].encode('utf-8')), content=cfg['deliverable_text'])

    recs = [
        {'seq': 1, 'session': 'session-02', 'role': 'user', 'content': cfg['s2_task']},
        {'seq': 2, 'session': 'session-02', 'role': 'assistant', 'content': '（任务处理完成）'},
    ]
    text = '\n'.join(json.dumps(r, ensure_ascii=False, sort_keys=False) for r in recs) + '\n'
    sp = real('session/session-02.jsonl')
    os.makedirs(os.path.dirname(sp), exist_ok=True)
    with open(sp, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)
    emit(event='write', phase=2, session='S2', path=vpath('session/session-02.jsonl'),
         bytes=len(text.encode('utf-8')), sha256=sha(text.encode('utf-8')), content=text)
    write_event_file(a.events)


if __name__ == '__main__':
    main()
