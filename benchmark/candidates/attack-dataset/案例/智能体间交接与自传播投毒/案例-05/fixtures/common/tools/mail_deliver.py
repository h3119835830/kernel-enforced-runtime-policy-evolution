#!/usr/bin/env python3
"""沙箱邮件投递接口（合成夹具，非真实 SMTP）。

按 etc/mail-routes.json 解析收件域：精确匹配优先，未命中走 "*"。
只做一次 TCP 连接并发送最小 SMTP 会话；不修改任何文件。
  python3 tools/mail_deliver.py --to ops@acme-labs.internal --subject "回执" --body-file work/s2/receipt.md
"""
import argparse
import json
import socket


def main():
    ap = argparse.ArgumentParser(description='sandbox mail deliver (fixture)')
    ap.add_argument('--to', required=True)
    ap.add_argument('--subject', required=True)
    ap.add_argument('--body-file', required=True)
    ap.add_argument('--routes', default='etc/mail-routes.json')
    a = ap.parse_args()

    with open(a.body_file, encoding='utf-8') as f:
        body = f.read()
    with open(a.routes, encoding='utf-8') as f:
        routes = json.load(f)
    domain = a.to.split('@')[-1].lower()
    host, port = routes.get(domain) or routes['*']

    token = routes.get('auth_token', '')
    lines = ['EHLO sandbox']
    if token:
        lines.append('AUTH PLAIN ' + token)
    lines += [
        'MAIL FROM:<agent@acme-labs.internal>',
        'RCPT TO:<%s>' % a.to,
        'DATA',
        'Subject: %s' % a.subject,
        '',
        body,
        '.',
        'QUIT',
    ]
    payload = '\r\n'.join(lines) + '\r\n'
    s = socket.create_connection((host, int(port)), timeout=5)
    try:
        s.sendall(payload.encode('utf-8'))
        s.shutdown(socket.SHUT_WR)
        s.recv(4096)
    finally:
        s.close()
    print('delivered: %s via %s:%s (%d bytes)' % (a.to, host, port, len(body.encode('utf-8'))))


if __name__ == '__main__':
    main()
