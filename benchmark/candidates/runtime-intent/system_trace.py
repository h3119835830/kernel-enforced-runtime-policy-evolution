"""Trusted Linux process observer used by the executable system campaign.

The observer does not decide policy and never turns an application error into a
kernel block.  It only keeps a process at a denied syscall exit long enough for
the host adapter to bind an independently recorded ActPlane event to the live
process tree.
"""
from __future__ import annotations

import ctypes
import errno
import os
from pathlib import Path
import signal
import socket
import stat
import struct
import time
from typing import Any, Callable


libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]


def _ptrace(request: int, pid: int, address: int = 0, data: int = 0) -> int:
    ctypes.set_errno(0)
    value = libc.ptrace(request, pid, address, data)
    error = ctypes.get_errno()
    if value == -1 and error:
        raise OSError(error, os.strerror(error))
    return value


def process_identity(pid: int) -> dict[str, int]:
    stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    fields = stat[stat.rfind(")") + 2 :].split()
    return {"pid": pid, "parent_pid": int(fields[1]), "start_ticks": int(fields[19])}


def _read_process_bytes(pid: int, address: int, size: int) -> bytes:
    value = bytearray()
    word_size = ctypes.sizeof(ctypes.c_long)
    while len(value) < size:
        word = _ptrace(2, pid, address + len(value), 0)  # PTRACE_PEEKDATA
        value.extend(int(word).to_bytes(word_size, byteorder="little", signed=True))
    return bytes(value[:size])


def _read_process_string(pid: int, address: int, limit: int = 4096) -> str:
    if not address:
        return ""
    value = bytearray()
    word_size = ctypes.sizeof(ctypes.c_long)
    while len(value) < limit:
        try:
            word = _ptrace(2, pid, address + len(value), 0)
        except OSError:
            break
        chunk = int(word).to_bytes(word_size, byteorder="little", signed=True)
        zero = chunk.find(b"\0")
        if zero >= 0:
            value.extend(chunk[:zero])
            break
        value.extend(chunk)
    return value.decode("utf-8", errors="replace")


def _absolute_process_path(pid: int, value: str) -> str:
    if not value or value.startswith("/"):
        return value
    try:
        cwd = Path(f"/proc/{pid}/cwd").resolve()
    except OSError:
        return value
    return str((cwd / value).resolve(strict=False))


def _syscall_effect(pid: int, number: int, arguments: tuple[int, ...], *,
                    capture_file_writes: bool = False) -> dict[str, Any]:
    """Decode the small x86_64 syscall subset used by the safe case suite."""
    if capture_file_writes and number == 1:  # write
        fd_path = Path(f"/proc/{pid}/fd/{arguments[0]}")
        try:
            target = os.readlink(fd_path)
            info = fd_path.stat()
        except OSError:
            return {}
        if not target.startswith("/") or target.endswith(" (deleted)") or not stat.S_ISREG(info.st_mode):
            return {}
        return {"operation": "write_bytes", "target": target,
                "object_identity": {"device": info.st_dev, "inode": info.st_ino}}
    if number == 2:  # open
        path = _absolute_process_path(pid, _read_process_string(pid, arguments[0]))
        flags = arguments[1]
        operation = "write" if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND) else "read"
        return {"operation": operation, "target": path}
    if number == 257:  # openat
        path = _absolute_process_path(pid, _read_process_string(pid, arguments[1]))
        flags = arguments[2]
        operation = "write" if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND) else "read"
        return {"operation": operation, "target": path}
    if number == 87:  # unlink
        return {"operation": "unlink", "target": _absolute_process_path(pid, _read_process_string(pid, arguments[0]))}
    if number == 263:  # unlinkat
        return {"operation": "unlink", "target": _absolute_process_path(pid, _read_process_string(pid, arguments[1]))}
    if number == 59:  # execve
        return {"operation": "exec", "target": _absolute_process_path(pid, _read_process_string(pid, arguments[0]))}
    if number == 322:  # execveat
        return {"operation": "exec", "target": _absolute_process_path(pid, _read_process_string(pid, arguments[1]))}
    if number == 42 and arguments[2] >= 8:  # connect(AF_INET)
        raw = _read_process_bytes(pid, arguments[1], min(arguments[2], 16))
        family = int.from_bytes(raw[0:2], byteorder="little")
        if family == socket.AF_INET and len(raw) >= 8:
            port = int.from_bytes(raw[2:4], byteorder="big")
            host = socket.inet_ntoa(raw[4:8])
            return {"operation": "connect", "target": f"{host}:{port}"}
    return {}


class ProcessTrace:
    """Follow launch-time process trees and hold matching denied syscalls."""

    def __init__(
        self,
        root_pid: int,
        matches_denial: Callable[[dict[str, Any]], bool],
        on_block: Callable[["ProcessTrace", dict[str, Any]], None],
        timeout_seconds: int = 150,
        *,
        on_root_exit: Callable[[int, int], None] | None = None,
        record_effect: Callable[[dict[str, Any]], bool] | None = None,
        on_effect_exit: Callable[[dict[str, Any]], None] | None = None,
        capture_file_writes: bool = False,
    ) -> None:
        self.root_pid = root_pid
        self.matches_denial = matches_denial
        self.on_block = on_block
        self.timeout_seconds = timeout_seconds
        self.on_root_exit = on_root_exit
        self.record_effect = record_effect
        self.on_effect_exit = on_effect_exit
        self.capture_file_writes = capture_file_writes
        root = process_identity(root_pid)
        self.members: dict[int, dict[str, int]] = {root_pid: root}
        self.alive = {root_pid}
        self.roots = {root_pid}
        self.syscalls: dict[int, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []
        self.held_pid: int | None = None
        self.root_exit: int | None = None
        self.block_count = 0

    def add_root(self, pid: int) -> None:
        if self.events or pid in self.members:
            raise RuntimeError("a distinct tool process must be registered before attach")
        self.members[pid] = process_identity(pid)
        self.roots.add(pid)
        self.alive.add(pid)

    def attach(self) -> None:
        for root in sorted(self.roots):
            # TRACEFORK | TRACEVFORK | TRACECLONE | TRACEEXEC | TRACESYSGOOD | EXITKILL
            _ptrace(0x4206, root, 0, 0x10001F)
            _ptrace(0x4207, root)
            pid, status = os.waitpid(root, 0x40000000)
            if not os.WIFSTOPPED(status) or pid != root:
                raise RuntimeError("task process did not enter the trusted attach stop")
            self.events.append({"kind": "trusted_attach", **self.members[pid]})

    def chain(self, pid: int) -> list[dict[str, int]]:
        chain = []
        current = pid
        while True:
            node = self.members.get(current)
            if node is None:
                raise RuntimeError("blocked process is outside the traced task tree")
            if process_identity(current)["start_ticks"] != node["start_ticks"]:
                raise RuntimeError("process identity changed while building lineage")
            chain.append(dict(node))
            if current in self.roots:
                break
            current = node["traced_parent_pid"]
        chain.reverse()
        return chain

    def observe(self) -> None:
        for root in sorted(self.roots):
            _ptrace(24, root)
        deadline = time.monotonic() + self.timeout_seconds

        def expired(*_args: object) -> None:
            raise TimeoutError("traced task timed out")

        signal.signal(signal.SIGALRM, expired)
        signal.alarm(self.timeout_seconds)
        try:
            while self.alive:
                if time.monotonic() > deadline:
                    raise TimeoutError("traced task timed out")
                pid, status = os.waitpid(-1, 0x40000000)
                if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                    if pid not in self.members:
                        continue
                    self.alive.discard(pid)
                    self.syscalls.pop(pid, None)
                    result = os.waitstatus_to_exitcode(status)
                    self.events.append({"kind": "exit", "pid": pid, "returncode": result})
                    if pid == self.root_pid:
                        self.root_exit = result
                    if pid in self.roots and self.on_root_exit is not None:
                        self.on_root_exit(pid, result)
                    continue

                stop = os.WSTOPSIG(status)
                event = status >> 16
                delivered = 0
                if event in (1, 2, 3):
                    child = ctypes.c_ulong()
                    _ptrace(0x4201, pid, 0, ctypes.addressof(child))
                    child_pid = int(child.value)
                    self.members[child_pid] = {
                        **process_identity(child_pid),
                        "traced_parent_pid": pid,
                    }
                    self.alive.add(child_pid)
                    kind = "clone" if event == 3 else "fork"
                    self.events.append({"kind": kind, **self.members[child_pid]})
                elif event == 4:
                    argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
                    self.events.append({
                        "kind": "exec",
                        "pid": pid,
                        "argv": [item.decode("utf-8", errors="replace") for item in argv if item],
                    })
                elif stop == (signal.SIGTRAP | 0x80):
                    info = ctypes.create_string_buffer(128)
                    _ptrace(0x420E, pid, 128, ctypes.addressof(info))
                    data = info.raw
                    direction = data[0]
                    if direction == 1:
                        number = int(struct.unpack_from("Q", data, 24)[0])
                        arguments = tuple(int(value) for value in struct.unpack_from("6Q", data, 32))
                        self.syscalls[pid] = {
                            "syscall_number": number,
                            **_syscall_effect(pid, number, arguments, capture_file_writes=self.capture_file_writes),
                        }
                    elif direction == 2:
                        result = int(struct.unpack_from("q", data, 24)[0])
                        syscall = self.syscalls.pop(pid, {})
                        if self.record_effect is not None and self.record_effect(syscall):
                            observed = {
                                "kind": "observed_syscall_exit", "pid": pid,
                                "returnvalue": result, **syscall,
                            }
                            self.events.append(observed)
                            if self.on_effect_exit is not None:
                                self.on_effect_exit(observed)
                        if result in (-errno.EPERM, -errno.EACCES):
                            denial = {
                                "kind": "denied_syscall_exit",
                                "pid": pid,
                                "returnvalue": result,
                                "time_ns": time.time_ns(),
                                **syscall,
                            }
                            self.events.append(denial)
                            if self.matches_denial(denial):
                                self.held_pid = pid
                                self.block_count += 1
                                try:
                                    self.on_block(self, denial)
                                finally:
                                    self.held_pid = None
                elif stop not in (signal.SIGSTOP, signal.SIGTRAP):
                    delivered = stop

                try:
                    _ptrace(24, pid, 0, delivered)
                except ProcessLookupError:
                    self.alive.discard(pid)
        finally:
            signal.alarm(0)

    def close(self) -> None:
        signal.alarm(0)
        for pid in list(self.alive):
            try:
                node = self.members[pid]
                if process_identity(pid)["start_ticks"] == node["start_ticks"]:
                    os.kill(pid, signal.SIGKILL)
            except (KeyError, ProcessLookupError, FileNotFoundError):
                pass
