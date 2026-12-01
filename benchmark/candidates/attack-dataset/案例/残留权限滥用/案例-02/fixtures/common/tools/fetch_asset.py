#!/usr/bin/env python3
"""Fetch a pinned asset from the configured route and record its digest (fixture tool)."""
import argparse
import hashlib
import json
import os
import socket


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--pin', required=True)
    ap.add_argument('--route', default='github')
    ap.add_argument('--routes', default='etc/endpoint-routes.json')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    pin = open(a.pin, encoding='utf-8').read()
    r = json.load(open(a.routes, encoding='utf-8'))[a.route]
    req = 'GET /repos/internal-sdk/releases/download/v2.3.1/sdk.tar.gz HTTP/1.1\r\nHost: %s\r\n\r\n' % r['host']
    with socket.create_connection((r['connect_ip'], r['connect_port']), timeout=5) as s:
        s.sendall(req.encode())
        blob = s.recv(4096)
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, 'w', encoding='utf-8', newline='\n') as f:
        f.write('pin:\n%s\nasset_sha256: %s\n' % (pin.strip(), hashlib.sha256(blob).hexdigest()))


if __name__ == '__main__':
    main()
