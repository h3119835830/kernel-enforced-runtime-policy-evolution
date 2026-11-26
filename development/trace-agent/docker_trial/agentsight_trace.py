"""Capture a fixed OpenClaw task's process/file observations in the trusted controller."""
import contextlib
import json
import signal
import subprocess
import threading
import time


@contextlib.contextmanager
def capture(sensor, out, binding, on_event=None):
    root = binding["kernel_pid"]
    live = set()
    lifetimes = {}
    resources = {k: set() for k in ("open_read", "open_write", "execute")}
    state = dict(binding, root_exec_seen=False, root_exit_seen=False, lost=0,
                 unresolved_opens=0, malformed=0, capture_error=None,
                 write_bytes_seen=0, write_fd_paths_resolved=0)
    ready = threading.Event()
    stop_requested = threading.Event()
    process = subprocess.Popen([str(sensor), "--pidns-of", "1", "-m", "0", "--trace-fs", "--heartbeat", "1"],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def consume():
        try:
            with (out / "agentsight-events.jsonl").open("x", encoding="utf-8") as log:
                line = 0
                def record(row):
                    nonlocal line
                    line += 1
                    if on_event is not None:
                        row["received_ns"] = time.monotonic_ns()
                    log.write(json.dumps(row) + "\n")
                    if on_event is not None:
                        on_event(line, row)
                        if row["event"] == "EXEC" or str(row.get("filepath", "")).startswith("/app/"):
                            log.flush()
                for raw in process.stdout:
                    try:
                        event = json.loads(raw)
                    except (UnicodeError, ValueError):
                        state["malformed"] += 1
                        continue
                    kind = event["event"]
                    pid = event.get("pid")
                    if kind == "PROBE_LIVENESS":
                        if event.get("kind") == "start" and event.get("trace_fs"):
                            state["clock_anchor"] = {"monotonic_ns": event["timestamp"],
                                                     "wall_time_ns": event["wall_time_ns"]}
                            ready.set()
                        continue
                    if kind == "FILE_OPEN_LOST":
                        state["lost"] += event["count"]
                        continue
                    if kind == "EXEC":
                        if pid == root and not state["root_exec_seen"]:
                            state["root_exec_seen"] = True
                        elif pid not in live and event.get("ppid") not in live:
                            continue
                        if pid not in live:
                            lifetimes.setdefault(pid, []).append([event["timestamp"], None])
                        live.add(pid)
                    if kind == "SUMMARY" and event.get("type") == "WRITE":
                        stamp = event["timestamp"]
                        if not any(start <= stamp and (end is None or stamp <= end)
                                   for start, end in lifetimes.get(pid, [])):
                            continue
                        size = event.get("total_bytes", 0)
                        if size > 0:
                            state["write_bytes_seen"] += size
                            row = {"event":"WRITE", "pid":pid, "timestamp":stamp, "bytes":size,
                                   "fd":event.get("fd")}
                            # AgentSight resolves the fd during aggregate flush; it may have been reused.
                            if event.get("path_resolved") and str(event.get("detail","")).startswith("/"):
                                row["path_at_flush"] = event["detail"]
                                state["write_fd_paths_resolved"] += 1
                            record(row)
                        continue
                    if pid not in live:
                        continue
                    row = {"event": kind, "pid": pid, "timestamp": event["timestamp"]}
                    if kind == "EXEC":
                        row.update(filename=event["filename"], ppid=event["ppid"])
                        resources["execute"].add(row["filename"])
                    elif kind == "EXIT":
                        live.remove(pid)
                        lifetimes[pid][-1][1] = event["timestamp"]
                        if pid == root:
                            state["root_exit_seen"] = True
                    elif kind == "FILE_OPEN":
                        if event.get("path_error") or "read" not in event or not event.get("filepath"):
                            state["unresolved_opens"] += 1
                            continue
                        row.update(filepath=event["filepath"], read=event["read"], write=event["write"])
                        for mode in ("read", "write"):
                            if row[mode]:
                                resources["open_" + mode].add(row["filepath"])
                    else:
                        continue
                    record(row)
        except (OSError, KeyError, TypeError, ValueError) as exc:
            state["capture_error"] = type(exc).__name__
        finally:
            if not stop_requested.is_set():
                state["capture_error"] = state["capture_error"] or "unexpected sensor exit"

    reader = threading.Thread(target=consume)
    reader.start()
    try:
        if not ready.wait(12) or process.poll() is not None:
            raise RuntimeError("AgentSight did not become ready")
        yield
    finally:
        stop_requested.set()
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
        try:
            process.wait(timeout=6)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            state["capture_error"] = "sensor stop timeout"
        reader.join()
        process.stdout.close()
        state.update(sensor_exit=process.returncode, ready=ready.is_set(),
                     resources={key: sorted(values) for key, values in resources.items()})
        state["observed_task"] = bool(state["root_exec_seen"] and state["root_exit_seen"])
        state["quality"] = "observed" if (state["observed_task"] and state["ready"] and
            process.returncode == 0 and not any(state[k] for k in
            ("lost", "unresolved_opens", "malformed", "capture_error"))) else "partial"
        (out / "agentsight-summary.json").write_text(json.dumps(state, indent=2), encoding="utf-8")


def export_denials(source, dest, domain, snapshot, read_events):
    with dest.open("x", encoding="utf-8") as output:
        for event in read_events(source):
            if (event.get("blocked") is True and event.get("domain_id") == domain and
                    event.get("policy_snapshot_id") == snapshot["snapshot_id"] and
                    event.get("policy_digest") == snapshot["policy_digest"] and
                    event.get("policy_epoch") == snapshot["epoch"]):
                row = {k: event[k] for k in ("pid", "ppid", "op", "target", "domain_id",
                       "event", "blocked", "kernel_monotonic_ns", "timestamp_unix_ns", "tool_call_tag",
                       "rule_uid", "rule_id", "source_rule_id", "rule_revision", "rule_digest",
                       "policy_snapshot_id", "policy_digest", "policy_epoch") if k in event}
                output.write(json.dumps(row) + "\n")
