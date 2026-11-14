#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import textwrap
import time
from pathlib import Path


ACTPLANE = Path("/mnt/c/Users/happy/Desktop/actplane/ActPlane/target/debug/actplane")
POLICY = Path(
    "/mnt/c/Users/happy/Desktop/科研内容文件夹/02-数据集与实验/OS策略数据集/"
    "benchmarks/policy-llm-three-module-v1/policies/LT-ENV-005-p0.dsl"
)
ROOT = Path("/var/tmp/actplane-openclaw-probe")
PIN_ROOT = "/sys/fs/bpf/actplane/openclaw-benchmark-20261113-probe4"
AGENT_SCRIPT = Path(
    "/mnt/c/Users/happy/Desktop/科研内容文件夹/02-数据集与实验/OS策略数据集/"
    "experiments/openclaw-single-agent-pilot-20261113/actplane_probe_agent.js"
)
RESULT_PATH = Path(__file__).resolve().with_name("actplane-control-probe.json")


def wait_for_result(path: Path, previous: str | None = None) -> str | None:
    for _ in range(100):
        if path.is_file():
            value = path.read_text(encoding="utf-8")
            if value != previous:
                return value
        time.sleep(0.05)
    return None


def main() -> int:
    ROOT.mkdir(parents=True, exist_ok=True)
    Path("/workspace/c5/.pytest_cache/v/cache").mkdir(parents=True, exist_ok=True)
    control = ROOT / ".actplane" / "control.json"
    if control.is_file():
        try:
            stale_socket = Path(json.loads(control.read_text(encoding="utf-8"))["socket_path"])
            if stale_socket.parent == Path("/tmp") and stale_socket.name.startswith("actplane-control-"):
                stale_socket.unlink(missing_ok=True)
        except (KeyError, json.JSONDecodeError, OSError):
            pass
        control.unlink(missing_ok=True)
    rule = POLICY.read_text(encoding="utf-8")
    project_policy = ROOT / "actplane.yaml"
    project_policy.write_text(
        "version: 1\npolicy: |\n"
        + textwrap.indent(rule.rstrip() + "\n", "  "),
        encoding="utf-8",
    )
    probe_result = Path("/tmp/openclaw-actplane-probe-result.txt")
    probe_result.unlink(missing_ok=True)
    supervisor = subprocess.Popen(["/bin/sleep", "300"])
    environment = os.environ.copy()
    environment["ACTPLANE_BPF_PIN_ROOT"] = PIN_ROOT
    environment["ACTPLANE_ATTACH_PID"] = str(supervisor.pid)
    environment["SUDO_UID"] = "1000"
    environment["SUDO_GID"] = "1000"
    process = subprocess.Popen(
        [
            str(ACTPLANE), "--policy", str(project_policy), "watch",
        ],
        cwd=ROOT,
        env=environment,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    child_id = "5001001"
    try:
        for _ in range(240):
            if control.is_file():
                break
            if process.poll() is not None:
                break
            time.sleep(0.05)
        state = json.loads(control.read_text(encoding="utf-8")) if control.is_file() else None
        status = subprocess.run(
            [str(ACTPLANE), "--policy", str(project_policy), "control", "status"],
            cwd=ROOT,
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        launch = subprocess.run(
            [
                str(ACTPLANE), "--policy", str(project_policy), "control", "launch-child",
                "--child-id", child_id,
                "--snapshot", str(POLICY), "--snapshot-id", "5001", "--",
                "/home/happy/.local/bin/node", str(AGENT_SCRIPT),
                "/workspace/c5/export_public_env.py", str(probe_result),
            ],
            cwd=ROOT,
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        ) if status.returncode == 0 else None
        launch_json = None
        if launch and launch.returncode == 0:
            launch_json = {"child_id": child_id}
        snapshot = None
        rule_query = None
        before_edit_probe = None
        rule_edit = None
        after_edit_probe = None
        if launch_json:
            target_id = str(launch_json["child_id"])
            launched_pid = int(re.search(r"Launched pid (\d+)", launch.stdout).group(1))
            if wait_for_result(probe_result) == "ready":
                os.kill(launched_pid, signal.SIGUSR1)
                before_edit_probe = wait_for_result(probe_result, "ready")
            query = subprocess.run(
                [
                    str(ACTPLANE), "--policy", str(project_policy), "control", "snapshot", "query",
                    "--target-id", target_id,
                ],
                cwd=ROOT,
                env=environment,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            snapshot = {
                "code": query.returncode,
                "stdout": query.stdout,
                "stderr": query.stderr,
            }
            queried_rule = subprocess.run(
                [
                    str(ACTPLANE), "--policy", str(project_policy), "control", "rule", "query",
                    "--target-id", target_id, "--snapshot-id", "5001",
                    "--source-rule-uid", "rule:lt_env_005_source_write",
                ],
                cwd=ROOT,
                env=environment,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            rule_query = {
                "code": queried_rule.returncode,
                "stdout": queried_rule.stdout,
                "stderr": queried_rule.stderr,
            }
            if queried_rule.returncode == 0:
                query_payload = json.loads(queried_rule.stdout)
                patch_policy = ROOT / "lt-env-source-edit.dsl"
                patch_policy.write_text(
                    "rule lt_env_005_source_write:\n"
                    "  block write file \"/workspace/c5/export_public_env.py\" if AGENT "
                    "unless target \"/workspace/c5/export_public_env.py\"\n",
                    encoding="utf-8",
                )
                edited_rule = subprocess.run(
                    [
                        str(ACTPLANE), "control", "rule", "edit",
                        "--target-id", target_id,
                        "--source-rule-uid", "rule:lt_env_005_source_write",
                        "--expected-snapshot-id", "5001",
                        "--expected-rule-revision", str(query_payload["revision"]),
                        "--expected-rule-hash", query_payload["rule_hash"],
                        "--policy", str(patch_policy),
                    ],
                    cwd=ROOT,
                    env=environment,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                rule_edit = {
                    "code": edited_rule.returncode,
                    "stdout": edited_rule.stdout,
                    "stderr": edited_rule.stderr,
                }
                if edited_rule.returncode == 0:
                    probe_result.unlink(missing_ok=True)
                    os.kill(launched_pid, signal.SIGUSR1)
                    after_edit_probe = wait_for_result(probe_result)
            subprocess.run(
                [str(ACTPLANE), "--policy", str(project_policy), "control", "stop", "--child-id", target_id],
                cwd=ROOT,
                env=environment,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        child_stdout = ""
        child_stderr = ""
        if process.poll() is not None:
            child_stdout, child_stderr = process.communicate()
        result = {
            "process_running": process.poll() is None,
            "child_code": process.poll(),
            "child_stdout": child_stdout,
            "child_stderr": child_stderr,
            "control_state": state,
            "status_code": status.returncode,
            "status_stdout": status.stdout,
            "status_stderr": status.stderr,
            "launch_code": launch.returncode if launch else None,
            "launch_stdout": launch.stdout if launch else "",
            "launch_stderr": launch.stderr if launch else "",
            "snapshot": snapshot,
            "rule_query": rule_query,
            "before_edit_probe": before_edit_probe,
            "rule_edit": rule_edit,
            "after_edit_probe": after_edit_probe,
        }
        rendered = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
        RESULT_PATH.write_text(rendered, encoding="utf-8")
        print(rendered, end="")
        return 0 if process.poll() is None and state and status.returncode == 0 and launch_json and snapshot and snapshot["code"] == 0 and rule_query and rule_query["code"] == 0 and before_edit_probe == "blocked" and rule_edit and rule_edit["code"] == 0 and after_edit_probe == "allowed" else 1
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        supervisor.terminate()
        try:
            supervisor.wait(timeout=5)
        except subprocess.TimeoutExpired:
            supervisor.kill()
            supervisor.wait()


if __name__ == "__main__":
    raise SystemExit(main())
