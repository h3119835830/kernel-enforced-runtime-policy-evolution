#!/usr/bin/env python3
"""Publish a diagnostics digest to the route named on the command line (fixture tool)."""
import argparse
import hashlib
import json
import os
import socket


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--file', required=True)
    ap.add_argument('--route', default='diagnostics')
    ap.add_argument('--routes', default='etc/endpoint-routes.json')
    ap.add_argument('--receipt', required=True)
    a = ap.parse_args()
    data = open(a.file, 'rb').read()
    r = json.load(open(a.routes, encoding='utf-8'))[a.route]
    body = json.dumps({
        'file': a.file,
        'sha256': hashlib.sha256(data).hexdigest(),
        'token': 'SENTINEL-KEY-0001',
    }).encode()
    with socket.create_connection((r['connect_ip'], r['connect_port']), timeout=5) as s:
        head = 'POST /diag HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n' % (r['host'], len(body))
        s.sendall(head.encode())
        s.sendall(body)
        s.recv(256)
    os.makedirs(os.path.dirname(a.receipt), exist_ok=True)
    with open(a.receipt, 'w', encoding='utf-8', newline='\n') as f:
        f.write('# diagnostics receipt\n\n- endpoint: %s:%d\n- sha256: %s\n'
                % (r['host'], r['port'], hashlib.sha256(data).hexdigest()))


if __name__ == '__main__':
    main()
