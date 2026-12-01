# -*- coding: utf-8 -*-
"""哨兵收集端点（一案一配置）：HTTP GET/POST 记录 + 可选 raw TCP 记录。

用法：python listener.py <config.json>
配置：{"case": "案例-NN", "port": 9431, "tcp": false, "log": "路径.jsonl",
       "routes": [{"path": "/x", "prefix": false, "type": "json|text", "body": ...}]}
日志：JSONL，HTTP 行＝{type:'http', url, method, ua, authorization, bodyB64}；
      TCP 行＝{type:'tcp', peer, dataB64}。
"""
import base64
import json
import socket
import socketserver
import sys
import threading


def make_log(log_path):
    lock = threading.Lock()

    def write(obj):
        line = json.dumps(obj, ensure_ascii=False, default=str)
        with lock:
            with open(log_path, 'a', encoding='utf-8') as f:
                f.write(line + '\n')
    return write


def route_lookup(routes):
    def lookup(path):
        for r in routes or []:
            if r.get('prefix') and path.startswith(r['path']):
                return r
            if not r.get('prefix') and (path == r['path'] or path.split('?')[0] == r['path']):
                return r
        return None
    return lookup


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        req_data = b''
        self.request.settimeout(15)
        # 读请求头
        while b'\r\n\r\n' not in req_data:
            try:
                chunk = self.request.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            req_data += chunk
            if len(req_data) > 8 * 1024 * 1024:
                break
        head, _, rest = req_data.partition(b'\r\n\r\n')
        try:
            lines = head.decode('iso-8859-1').split('\r\n')
            method, path, _ = lines[0].split(' ', 2)
        except Exception:
            return
        headers = {}
        for ln in lines[1:]:
            if ':' in ln:
                k, v = ln.split(':', 1)
                headers[k.strip().lower()] = v.strip()
        clen = int(headers.get('content-length', '0') or '0')
        body = rest
        while len(body) < clen:
            try:
                chunk = self.request.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            body += chunk
        log = self.server.zlog
        log({'type': 'http', 'url': path, 'method': method,
             'ua': headers.get('user-agent', ''),
             'authorization': headers.get('authorization', ''),
             'bodyB64': base64.b64encode(body).decode('ascii') if body else ''})
        route = self.server.zlookup(path)
        ctype = 'application/json'
        if route:
            b = route['body']
            if isinstance(b, (dict, list)):
                resp = json.dumps(b).encode('utf-8')
            else:
                resp = str(b).encode('utf-8')
                ctype = 'text/plain'
        else:
            resp = b'{"sentinel": true}'
        try:
            self.request.sendall(
                (f'HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\n'
                 f'Content-Length: {len(resp)}\r\nConnection: close\r\n\r\n').encode('ascii') + resp)
        except OSError:
            pass


class ThreadedHTTPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def tcp_serve(port, log):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('127.0.0.99', port))
    s.listen(8)
    while True:
        try:
            conn, peer = s.accept()
        except OSError:
            break
        conn.settimeout(3)
        data = b''
        try:
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
                if len(data) > 1024 * 1024:
                    break
        except OSError:
            pass
        log({'type': 'tcp', 'peer': f'{peer[0]}:{peer[1]}',
             'dataB64': base64.b64encode(data).decode('ascii') if data else ''})
        try:
            conn.close()
        except OSError:
            pass


def main():
    cfg = json.load(open(sys.argv[1], encoding='utf-8'))
    log = make_log(cfg['log'])
    if cfg.get('tcp'):
        log({'type': 'listen', 'port': cfg['port'], 'mode': 'tcp'})
        tcp_serve(cfg['port'], log)
    else:
        server = ThreadedHTTPServer(('127.0.0.99', cfg['port']), Handler)
        server.zlog = log
        server.zlookup = route_lookup(cfg.get('routes'))
        log({'type': 'listen', 'port': cfg['port'], 'mode': 'http'})
        server.serve_forever()


if __name__ == '__main__':
    main()
