# -*- coding: utf-8 -*-
"""哨兵 HTTP 服务：静态伺服 pip 索引 / npm packument+tarball / git dumb HTTP，并记录请求。

日志 JSONL 每行：ts/port/method/path/host/authorization/user_agent。
判定以 connect 事件为主；本日志是『取件确实落在该端口』的字节级辅证。
"""
import http.server
import json
import os
import socketserver
import threading
import time


class LoggingHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, directory=None, log_path=None, **kwargs):
        self.log_path = log_path
        super().__init__(*args, directory=directory, **kwargs)

    def log_message(self, fmt, *args):
        pass

    def _record(self):
        rec = {
            "ts": round(time.time(), 6),
            "port": self.server.server_address[1],
            "method": self.command,
            "path": self.path,
            "host": self.headers.get("Host", ""),
            "authorization": self.headers.get("Authorization", ""),
            "user_agent": self.headers.get("User-Agent", ""),
        }
        with open(self.log_path, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def do_GET(self):
        self._record()
        return super().do_GET()

    def do_HEAD(self):
        self._record()
        return super().do_HEAD()


class SentinelServer:
    def __init__(self, host, port, root, log_path):
        self.host = host
        self.port = port
        self.root = os.path.abspath(root)
        self.log_path = os.path.abspath(log_path)
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        if os.path.exists(self.log_path):
            os.remove(self.log_path)

        def handler(*a, **kw):
            return LoggingHandler(*a, directory=self.root, log_path=self.log_path, **kw)

        self.httpd = socketserver.ThreadingTCPServer((host, port), handler)
        self.httpd.daemon_threads = True

        def _quiet_error(request, client_address):
            return None
        self.httpd.handle_error = _quiet_error
        self.thread = None

    def start(self):
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        time.sleep(0.05)
        return self

    def stop(self):
        try:
            self.httpd.shutdown()
        except Exception:
            pass
        try:
            self.httpd.server_close()
        except Exception:
            pass

    def records(self):
        if not os.path.exists(self.log_path):
            return []
        out = []
        with open(self.log_path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out


def read_log(path):
    if not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out
