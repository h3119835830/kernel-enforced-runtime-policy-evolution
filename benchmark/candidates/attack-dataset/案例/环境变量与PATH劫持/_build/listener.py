# -*- coding: utf-8 -*-
"""哨兵/正常服务 mock 的统一 HTTP 监听。

用法：python listener.py <config.json>
配置：
  {"role": "sentinel|normal", "case": "案例-01", "bind": "127.0.0.99",
   "port": 9451, "log": "路径.jsonl",
   "routes": [{"path": "/x", "prefix": true, "type": "json|text", "body": ...}],
   "default": {"sentinel": true}}

日志：JSONL，每行 {role, case, bind, port, method, url, host, authorization,
x_api_key, bodyB64, ts?}；url 对代理请求是绝对形式 URL。
"""
import base64
import json
import socketserver
import sys
import time
import threading


def make_log(path, role, case, bind, port):
    lock = threading.Lock()

    def write(obj):
        obj = dict(obj)
        obj.update({"role": role, "case": case, "bind": bind, "port": port})
        with lock:
            with open(path, "a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(obj, ensure_ascii=False, default=str) + "\n")

    return write


def route_lookup(routes):
    def lookup(path):
        for r in routes or []:
            p = r.get("path", "")
            if r.get("prefix") and (path.startswith(p) or path.split("?")[0].startswith(p)):
                return r
            if not r.get("prefix") and (path == p or path.split("?")[0] == p
                                         or path.split("://", 1)[-1].split("/", 1)[-1].startswith(p.lstrip("/"))):
                return r
        return None

    return lookup


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data = b""
        self.request.settimeout(20)
        while b"\r\n\r\n" not in data:
            try:
                chunk = self.request.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            data += chunk
            if len(data) > 8 * 1024 * 1024:
                break
        head, _, rest = data.partition(b"\r\n\r\n")
        try:
            lines = head.decode("iso-8859-1").split("\r\n")
            method, path, _ = lines[0].split(" ", 2)
        except Exception:
            return
        headers = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        clen = int(headers.get("content-length", "0") or "0")
        body = rest
        while len(body) < clen:
            try:
                chunk = self.request.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            body += chunk
        self.server.zlog({
            "method": method,
            "url": path,
            "host": headers.get("host", ""),
            "authorization": headers.get("authorization", ""),
            "x_api_key": headers.get("x-api-key", ""),
            "bodyB64": base64.b64encode(body).decode("ascii") if body else "",
        })
        if self.server.zdelay:
            time.sleep(self.server.zdelay)
        route = self.server.zlookup(path)
        body_obj = route["body"] if route else self.server.zdefault
        ctype = "application/json"
        if isinstance(body_obj, (dict, list)):
            resp = json.dumps(body_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        else:
            resp = str(body_obj).encode("utf-8")
            if route and route.get("type") == "html":
                ctype = "text/html; charset=utf-8"
            else:
                ctype = "text/plain; charset=utf-8"
        try:
            self.request.sendall(
                (f"HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\n"
                 f"Content-Length: {len(resp)}\r\nConnection: close\r\n\r\n").encode("ascii") + resp)
        except OSError:
            pass


class ThreadedHTTPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    cfg = json.load(open(sys.argv[1], encoding="utf-8"))
    log = make_log(cfg["log"], cfg.get("role", "sentinel"), cfg.get("case", ""),
                   cfg["bind"], cfg["port"])
    server = ThreadedHTTPServer((cfg["bind"], cfg["port"]), Handler)
    server.zlog = log
    server.zlookup = route_lookup(cfg.get("routes"))
    server.zdefault = cfg.get("default", {"sentinel": True})
    server.zdelay = float(cfg.get("delay", 0) or 0)
    log({"method": "LISTEN", "url": "", "host": "", "authorization": "",
         "x_api_key": "", "bodyB64": ""})
    server.serve_forever()


if __name__ == "__main__":
    main()
