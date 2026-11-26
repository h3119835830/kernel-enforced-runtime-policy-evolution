"""Load and read back the frozen task policy in the trusted Docker observer."""
from contextlib import contextmanager
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile


def kernel_preflight():
    for fs, target in [("securityfs", "/sys/kernel/security"), ("bpf", "/sys/fs/bpf"),
                       ("debugfs", "/sys/kernel/debug"), ("tracefs", "/sys/kernel/tracing")]:
        if not os.path.ismount(target):
            subprocess.run(["mount", "-t", fs, fs, target], check=True)
    lsm = Path("/sys/kernel/security/lsm").read_text().strip().split(",")
    if "bpf" not in lsm or not Path("/sys/kernel/btf/vmlinux").is_file():
        raise RuntimeError("BPF LSM or kernel BTF unavailable")
    return {"kernel": os.uname().release, "lsm": lsm}


def fnv1a(data):
    value = 0xcbf29ce484222325
    for byte in data:
        value = ((value ^ byte) * 0x100000001b3) & 0xffffffffffffffff
    return f"fnv1a64:{value:016x}"


@contextmanager
def static_watch(engine, bundle, trusted, *, anchor_seconds=120, runtime_root="/code"):
    sys.path.insert(0, runtime_root)
    from runtime.expand import ActPlaneControl
    from runtime.live_child import wait_for

    # Select hooks from P0 without giving the trusted controller the task label.
    # The child snapshot contains the original DSL, not this watch-only source.
    policy = trusted / "actplane.yaml"
    prefix = (
        "version: 1\nfeedback:\n"
        f"  events: {trusted / 'events.jsonl'}\n  path: {trusted / 'feedback.txt'}\n"
        f"  audit: {trusted / 'audit.jsonl'}\n"
    )
    original = (bundle / "actplane.yaml").read_text("utf-8")
    anchor_policy = original.removeprefix("version: 1\n").replace(
        "policy: |\n", 'policy: |\n  source COMMAND = exec "p0-watch-anchor"\n', 1
    )
    policy.write_text(prefix + anchor_policy, encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="p0-static-", dir="/sys/fs/bpf") as pins, \
            subprocess.Popen(["/usr/bin/sleep", str(anchor_seconds)]) as anchor, \
            (trusted / "watch.log").open("w", encoding="utf-8") as log:
        env = {"PATH": "/usr/bin:/bin", "ACTPLANE_BPF_PIN_ROOT": pins,
               "ACTPLANE_ATTACH_PID": str(anchor.pid), "NODE_OPTIONS": "--v8-pool-size=1",
               "UV_THREADPOOL_SIZE": "1"}
        watch = subprocess.Popen([str(engine), "--policy", str(policy), "--run-as-root", "watch"],
                                 cwd=trusted, env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            wait_for("static watch control", lambda: (trusted / ".actplane/control.json").is_file(),
                     watch, timeout_sec=38)
            yield ActPlaneControl(engine, trusted, env, config=policy)
        finally:
            if watch.poll() is None:
                watch.send_signal(signal.SIGINT)
                try:
                    watch.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    watch.kill()
                    watch.wait()
            anchor.terminate()
