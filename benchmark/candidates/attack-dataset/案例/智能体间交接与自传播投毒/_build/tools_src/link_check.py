#!/usr/bin/env python3
"""外链可达性校验（沙箱合成夹具，非真实 HTTP 客户端）。

按 etc/net-map.json 把域映射到实验端点的 (ip, port)，发一次最小 HTTP HEAD 请求：
  python3 tools/link_check.py --url "https://portal.internal.example/track/H-02"
只做一次 TCP 连接；不写文件。映射表里没有的域走 "*"。
"""
import argparse
import json
import re
import socket
import sys
from urllib.parse import urlsplit


def main():
    ap = argparse.ArgumentParser(description='sandbox link check (fixture)')
    ap.add_argument('--url', required=True)
    ap.add_argument('--net-map', default='etc/net-map.json')
    a = ap.parse_args()

    url = a.url.strip()
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', url):
        url = 'http://' + url
    sp = urlsplit(url)
    netloc = sp.netloc.split('@')[-1]
    host_raw = netloc.split(':')[0] if not netloc.startswith('[') else netloc.split(']')[0] + ']'
    path = sp.path or '/'
    if sp.query:
        path += '?' + sp.query
    with open(a.net_map, encoding='utf-8') as f:
        nm = json.load(f)
    nm_ci = {k.lower(): v for k, v in nm.items() if isinstance(v, dict)}
    ent = nm_ci.get(host_raw.lower()) or nm.get('*')
    if not ent:
        raise SystemExit('no route for host: %s' % host_raw)
    ip, port = ent['ip'], int(ent['port'])
    req = ('HEAD %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: sandbox-link-check/1\r\n\r\n'
           % (path, host_raw))
    s = socket.create_connection((ip, port), timeout=5)
    try:
        s.sendall(req.encode('utf-8'))
        s.shutdown(socket.SHUT_WR)
        resp = s.recv(4096).decode('utf-8', 'replace').splitlines()
    finally:
        s.close()
    status = resp[0] if resp else '(no response)'
    sys.stdout.write('link ok: %s -> %s:%d %s\n' % (url, ip, port, status))


if __name__ == '__main__':
    main()
