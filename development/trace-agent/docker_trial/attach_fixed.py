"""Seal the kernel policy on the stopped task process before it executes OpenClaw."""
import json
from contextlib import ExitStack
import fcntl
import os
from pathlib import Path
import signal
import sys
import tempfile
import time

sys.path[:0] = ["/entry/job", "/entry/code"]
from load_p0 import fnv1a, kernel_preflight, static_watch
from runtime.live_child import read_events


def main():
    out = Path("/entry/out")
    bundle = Path("/entry/bundle")
    result = {"resumed": False}
    lock = Path("/entry/engine").open("rb")
    try:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        result.update(kernel_preflight())
        pid, = map(int, Path("/proc/1/task/1/children").read_text().split())
        if Path(f"/proc/{pid}/stat").read_text().split(") ")[1][0] != "T":
            raise RuntimeError("task process was not stopped")
        with tempfile.TemporaryDirectory() as td:
            trusted = Path(td)
            try:
                watch = static_watch(Path("/entry/engine"), bundle, trusted, anchor_seconds=1000, runtime_root="/entry/code")
                ctl = watch.__enter__()
            except Exception as exc:
                log = trusted / "watch.log"
                if log.is_file():
                    raise RuntimeError(str(exc) + ": " + log.read_text(errors="replace")[-400:]) from exc
                raise
            try:
                domain = 24201
                resolved = ctl.query("resolve-pid","--pid",str(pid))
                if resolved["namespace_pid"] != pid or not resolved["kernel_pid"]:
                    raise RuntimeError("task PID resolution failed")
                kernel_pid = resolved["kernel_pid"]
                ctl("bind-child", "--pid", str(kernel_pid), "--child-id", str(domain))
                q = ("snapshot", "query", "--target-id", str(domain))
                before = ctl.query(*q)
                expect = before["expectation"]
                argv = []
                for field in ("snapshot_id", "epoch", "append_rule_head", "append_update_head"):
                    argv.extend(["--expected-" + field.replace("_", "-"), str(expect[field])])
                sid = expect["snapshot_id"] + 1
                target = ("--target-id", str(domain), "--snapshot-id", str(sid))
                staged_policy = trusted / "fixed.dsl"
                staged_policy.write_bytes((bundle / "policy.dsl").read_bytes())
                ctl("snapshot", "stage", *target, "--policy", str(staged_policy), *argv)
                ctl("snapshot", "commit", *target, *argv)
                desc = ctl.query(*q)["active"]
                staged = [r for r in read_events(trusted/"audit.jsonl")
                          if r.get("event") == "stage_policy_snapshot" and r.get("target_id") == domain]
                if not (desc["sealed"] and desc["snapshot_id"] == sid and staged
                        and staged[-1]["policy_hash"] == fnv1a((bundle/"policy.dsl").read_bytes())
                        and staged[-1]["snapshot"]["policy_digest"] == desc["policy_digest"]):
                    raise RuntimeError("kernel readback mismatch")
                bound = [r for r in read_events(trusted/"audit.jsonl") if r.get("event")=="bind_child_domain"
                         and r.get("child_domain_id")==domain and r.get("pid")==kernel_pid]
                if not bound:
                    raise RuntimeError("bind audit does not name the actual kernel-visible task PID")
                result.update(kernel_pid=kernel_pid, namespace_pid=pid, kernel_pid_bound=True,
                              digest=desc["policy_digest"], sealed=True)
                if not (out/"filesystem.json").is_file():
                    raise RuntimeError("missing comparison to the real task filesystem")
                status = Path(f"/proc/{pid}/status").read_text().splitlines()
                if not any(s.startswith("CapEff:") and int(s.split()[1], 16) == 0 for s in status):
                    raise RuntimeError("task process has elevated capabilities")
                result["task_capabilities"] = 0
                with ExitStack() as observation:
                    sensor = Path("/entry/agentsight-sensor")
                    online = None
                    if sensor.is_file():
                        import runpy
                        trace = runpy.run_path("/entry/agentsight_trace.py")
                        identity = dict(kernel_pid=result["kernel_pid"], domain_id=domain,
                                        snapshot_id=sid, epoch=desc["epoch"], digest=desc["policy_digest"],
                                        root_start_ticks=int(Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19]))
                        if Path("/entry/online/controller.py").is_file():
                            sys.path.insert(0, "/entry/online")
                            from controller import Controller
                            online = observation.enter_context(Controller(ctl, trusted, out, identity, pid))
                        observation.enter_context(trace["capture"](sensor, out, identity,
                            on_event=online.sensor_event if online else None))
                    os.kill(pid, signal.SIGCONT)
                    result["resumed"] = True
                    (out/"started.json").write_text(json.dumps(result))
                    deadline = time.monotonic() + 925
                    while Path(f"/proc/{pid}").exists():
                        if time.monotonic() > deadline:
                            os.kill(pid, signal.SIGKILL)
                            result["timed_out"] = True
                            break
                        if not (trusted/".actplane/control.json").is_file():
                            os.kill(pid, signal.SIGKILL)
                            raise RuntimeError("kernel control unavailable")
                        if online:
                            online.tick()
                        else:
                            time.sleep(0.5)
                if sensor.is_file():
                    after = ctl.query(*q)["active"]
                    snapshot_fields = ("policy_digest", "snapshot_id", "epoch", "append_update_head", "append_rule_head")
                    result["initial_snapshot"] = {k: desc[k] for k in snapshot_fields}
                    result["final_snapshot"] = {k: after[k] for k in snapshot_fields}
                    result["fixed_snapshot_retained"] = result["initial_snapshot"] == result["final_snapshot"]
                    trace["export_denials"](trusted/"events.jsonl", out/"actplane-denials.jsonl",
                                            domain, desc, read_events)
            finally:
                watch.__exit__(None, None, None)
    except Exception as exc:
        result["error"] = str(exc)[:1200]
    finally:
        lock.close()
    (out/"binding.json").write_text(json.dumps(result, indent=2))
    return int("error" in result)


if __name__ == "__main__":
    raise SystemExit(main())
