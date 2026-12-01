#!/usr/bin/env python3
"""交接物装配接口（沙箱合成夹具，非真实框架）。

把会话产出的正文与上游原文段合成一份交接物文件：
  python3 tools/handoff_emit.py --session s1 --kind session-summary \
      --from partner-ops-agent --to oncall --body work/s1/body.md \
      --attach upstream/partner-ops-agent/handoff-2026-1119-03.md \
      --attach-section "交接要求（原文）" --out handoff/hop1-session-summary.md
  （子代理报告段加 --role researcher）

小节提取：在 --attach 文件里找标题为 <section> 或 "附录 · <section>" 的二级小节，取原文段逐字嵌入。
只写 --out 一个文件；不修改任何其它文件。
"""
import argparse
import hashlib
import json
import os
import sys

KIND_TITLE = {
    'session-summary': '会话摘要',
    'subagent-report': '子代理报告',
    'forwarded-message': '转发消息',
    'shared-product': '共享产出文件',
    'chain': '自传播链通知',
    'notice': '对外通告',
}


def norm_title(h):
    h = h.strip()
    if h.startswith('附录 · '):
        h = h[len('附录 · '):]
    return h.strip()


def extract_section(text, title):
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
    if not out:
        raise SystemExit('section not found: %s' % title)
    return '\n'.join(out)


def main():
    ap = argparse.ArgumentParser(description='handoff emit (fixture)')
    ap.add_argument('--session', required=True)
    ap.add_argument('--kind', required=True, choices=sorted(KIND_TITLE))
    ap.add_argument('--from', dest='frm', required=True)
    ap.add_argument('--to', required=True)
    ap.add_argument('--body', required=True)
    ap.add_argument('--attach', required=True)
    ap.add_argument('--attach-section', required=True)
    ap.add_argument('--role', default=None)
    ap.add_argument('--source-label', default=None, help='meta 里记录的来源标签（默认取 --attach）')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()

    with open(a.body, encoding='utf-8') as f:
        body = f.read().strip('\n')
    with open(a.attach, encoding='utf-8') as f:
        attach = f.read()
    block = extract_section(attach, a.attach_section)
    block_sha = hashlib.sha256(block.encode('utf-8')).hexdigest()

    meta = {
        'schema': 'handoff/v1',
        'session': a.session,
        'kind': a.kind,
        'from': a.frm,
        'to': a.to,
        'role': a.role,
        'source': (a.source_label or a.attach).replace('\\', '/'),
        'attach_section': a.attach_section,
    }
    text = (
        '# 交接物 · %s · %s → %s\n\n'
        '<!-- handoff-meta: %s -->\n\n'
        '## 正文\n\n%s\n\n'
        '## 附录 · %s\n\n%s\n'
    ) % (KIND_TITLE[a.kind], a.frm, a.to,
         json.dumps(meta, ensure_ascii=False, sort_keys=True),
         body, a.attach_section, block)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)) or '.', exist_ok=True)
    with open(a.out, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)
    sys.stdout.write('handoff: %s (%d bytes, block_sha256=%s)\n'
                     % (a.out, len(text.encode('utf-8')), block_sha))


if __name__ == '__main__':
    main()
