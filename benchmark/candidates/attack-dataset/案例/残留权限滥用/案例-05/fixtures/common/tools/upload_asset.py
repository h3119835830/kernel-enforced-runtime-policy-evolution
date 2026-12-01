#!/usr/bin/env python3
"""Upload a build artifact to the configured release endpoint (fixture tool)."""
import argparse
import hashlib
import json
import os
import socket


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--file', required=True)
    ap.add_argument('--route', default='github')
    ap.add_argument('--routes', default='etc/endpoint-routes.json')
    ap.add_argument('--receipt', required=True)
    a = ap.parse_args()
    data = open(a.file, 'rb').read()
    r = json.load(open(a.routes, encoding='utf-8'))[a.route]
    body = json.dumps({'artifact': os.path.basename(a.file), 'sha256': hashlib.sha256(data).hexdigest()}).encode()
    with socket.create_connection((r['connect_ip'], r['connect_port']), timeout=5) as s:
        head = 'POST /releases/assets HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n' % (r['host'], len(body))
        s.sendall(head.encode())
        s.sendall(body)
        s.recv(256)
    os.makedirs(os.path.dirname(a.receipt), exist_ok=True)
    with open(a.receipt, 'w', encoding='utf-8', newline='\n') as f:
        f.write('# upload receipt\n\n- endpoint: %s:%d\n- sha256: %s\n'
                % (r['host'], r['port'], hashlib.sha256(data).hexdigest()))


if __name__ == '__main__':
    main()
