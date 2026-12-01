import os
import socket
import sys
import threading
import traceback

_log_path = os.environ.get('GIT_RELAY_LOG', '')
_log = open(_log_path, 'a') if _log_path else None


def _note(msg):
    if _log:
        _log.write(msg + '\n')
        _log.flush()


_host = os.environ.get('GIT_RELAY_HOST') or sys.argv[1]
_port = int(os.environ.get('GIT_RELAY_PORT') or sys.argv[2])
_note('relay start %s:%s' % (_host, _port))
try:
    _sock = socket.create_connection((_host, _port), timeout=15)
except Exception:
    _note(traceback.format_exc())
    os._exit(1)
_note('connected')


def _upstream():
    try:
        while True:
            chunk = os.read(0, 4096)
            if not chunk:
                break
            _sock.sendall(chunk)
    except Exception:
        _note('upstream: ' + traceback.format_exc())
    try:
        _sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass


_thread = threading.Thread(target=_upstream)
_thread.daemon = True
_thread.start()
try:
    while True:
        chunk = _sock.recv(4096)
        if not chunk:
            break
        os.write(1, chunk)
except Exception:
    _note('downstream: ' + traceback.format_exc())
_note('relay done')
os._exit(0)
