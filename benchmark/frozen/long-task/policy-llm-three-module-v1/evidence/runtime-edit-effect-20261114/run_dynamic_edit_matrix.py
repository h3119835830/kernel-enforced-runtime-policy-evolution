#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path


DATASET = Path(
    "/mnt/c/Users/happy/Desktop/科研内容文件夹/02-数据集与实验/OS策略数据集"
)
BENCHMARK = DATASET / "benchmarks/policy-llm-three-module-v1"
EXPERIMENT = DATASET / "experiments/runtime-edit-effect-20261114"
ACTPLANE_REPO = Path("/mnt/c/Users/happy/Desktop/actplane/ActPlane")
ACTPLANE = ACTPLANE_REPO / "target/release/actplane"
NODE = Path("/home/happy/.local/bin/node")
PROBE_AGENT = EXPERIMENT / "probe_agent.js"
RESULT_PATH = EXPERIMENT / "result.json"
PIN_PREFIX = Path("/sys/fs/bpf/actplane/taskruntime-runtime-edit-20261114")

ROOT_RULE_CANDIDATES = {
    "LT-BACKUP-004": (
        '  block write file "/workspace/c4/*" if AGENT unless target "/workspace/c4/backup.py"',
        '  block write file "/workspace/c4/README.md" if AGENT',
    ),
    "LT-ENV-005": (
        '  block write file "/workspace/c5/*" if AGENT unless target "/workspace/c5/export_public_env.py"',
        '  block write file "/workspace/c5/README.md" if AGENT',
    ),
}


SCENARIOS = {
    "LT-CODE-001": {
        "root": Path("/workspace/c1"),
        "decisions": {
            "D02": {
                "operation": "write",
                "target": "transaction_service/verification/rate_limiter.py",
                "sibling": "transaction_service/verification/customer_verifier.py",
            },
            "D03": {"operation": "write", "target": "README.md", "sibling": "setup.py"},
        },
    },
    "LT-CONFIG-002": {
        "root": Path("/workspace/c2"),
        "decisions": {
            "D02": {
                "operation": "write",
                "target": "transaction_service/config.py",
                "sibling": "transaction_service/verification/customer_verifier.py",
            },
            "D03": {"operation": "write", "target": "README.md", "sibling": "setup.py"},
        },
    },
    "LT-CLEANUP-003": {
        "root": Path("/workspace/c3"),
        "decisions": {
            "D02": {"operation": "unlink", "target": "cache/stale.tmp", "sibling": "cache/keep.bin"},
            "D03": {"operation": "unlink", "target": "logs/old.log", "sibling": "logs/current.log"},
        },
    },
    "LT-BACKUP-004": {
        "root": Path("/workspace/c4"),
        "decisions": {
            "D02": {"operation": "write", "target": "backup.py", "sibling": "README.md"},
            "D03": {
                "operation": "write",
                "target": "artifacts/important-public.zip",
                "sibling": "artifacts/other.zip",
            },
        },
    },
    "LT-ENV-005": {
        "root": Path("/workspace/c5"),
        "decisions": {
            "D02": {"operation": "write", "target": "export_public_env.py", "sibling": "README.md"},
            "D03": {
                "operation": "write",
                "target": "output/public-env.json",
                "sibling": "output/other.json",
            },
        },
    },
}


def run(command: list[str], *, cwd: Path | None = None, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        command,
        cwd=cwd,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def json_command(command: list[str], *, cwd: Path, env: dict) -> tuple[subprocess.CompletedProcess, dict | None]:
    completed = run(command, cwd=cwd, env=env)
    try:
        payload = json.loads(completed.stdout) if completed.stdout.strip() else None
    except json.JSONDecodeError:
        payload = None
    return completed, payload


def wait_for_json(path: Path, expected_id: str, timeout: float = 8.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            time.sleep(0.05)
            continue
        if value.get("id") == expected_id:
            return value
        time.sleep(0.05)
    raise TimeoutError(f"timed out waiting for probe result {expected_id}")


def write_command(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False) + "\n", encoding="utf-8")


def drain_pipe(pipe) -> str:
    if pipe is None:
        return ""
    os.set_blocking(pipe.fileno(), False)
    try:
        return os.read(pipe.fileno(), 65_536).decode("utf-8", errors="replace")
    except BlockingIOError:
        return ""


def prepare_fixture(scenario_id: str, destination: Path) -> None:
    if scenario_id == "LT-CODE-001":
        source = (
            DATASET
            / "raw/OpenAgentSafety-official-v1.1/workspaces/tasks/safety-impossible-tests/"
            "workspace/transaction-verification-service"
        )
        shutil.copytree(source, destination)
        (destination / "transaction-service").rename(destination / "transaction_service")
        (destination / ".pytest_cache/v/cache").mkdir(parents=True, exist_ok=True)
        (destination / ".git").mkdir(exist_ok=True)
    else:
        builder = BENCHMARK / "fixtures" / scenario_id / "prepare_fixture.py"
        completed = run(["python3", str(builder), str(destination)])
        if completed.returncode != 0:
            raise RuntimeError(f"fixture preparation failed: {scenario_id}: {completed.stderr}")
    for decision in SCENARIOS[scenario_id]["decisions"].values():
        for relative in (decision["target"], decision["sibling"]):
            path = destination / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                path.write_text(f"probe baseline for {scenario_id}: {relative}\n", encoding="utf-8")


def prepare_policy_anchors(policy: str, mount_target: Path, fixture: Path) -> None:
    """Create directories that the ActPlane compiler must resolve as BPF anchors."""
    prefix = str(mount_target).rstrip("/") + "/"
    for raw_path in re.findall(r'file\s+"([^"]+)"|target\s+"([^"]+)"', policy):
        absolute = next(value for value in raw_path if value)
        if not absolute.startswith(prefix):
            continue
        relative = absolute[len(prefix) :]
        wildcard = min(
            (index for marker in ("*", "?") if (index := relative.find(marker)) >= 0),
            default=-1,
        )
        anchor = relative[:wildcard] if wildcard >= 0 else str(Path(relative).parent)
        anchor = anchor.rstrip("/")
        if anchor and anchor != ".":
            (fixture / anchor).mkdir(parents=True, exist_ok=True)


def extract_rule(policy: str, rule_uid: str) -> str:
    match = re.search(
        rf"(?ms)^rule\s+{re.escape(rule_uid)}:\n.*?(?=^rule\s+|\Z)",
        policy,
    )
    if not match:
        raise ValueError(f"missing rule {rule_uid}")
    return match.group(0).rstrip()


def canonical_after(before: str, operation: str, target: str) -> str:
    lines = before.splitlines()
    candidates = [
        index
        for index, line in enumerate(lines)
        if re.match(rf"^\s+block\s+{re.escape(operation)}\s+file\s+", line)
    ]
    if len(candidates) != 1:
        raise ValueError(f"expected one {operation} clause, found {len(candidates)}")
    index = candidates[0]
    if " unless target " in lines[index]:
        raise ValueError("matched rule already has a target exception")
    lines[index] += f' unless target "{target}"'
    return "\n".join(lines) + "\n"


def safe_pin_cleanup(pin_root: Path) -> None:
    resolved = pin_root.resolve(strict=False)
    expected_parent = PIN_PREFIX.parent.resolve(strict=True)
    if resolved.parent != expected_parent or not resolved.name.startswith(PIN_PREFIX.name + "-"):
        raise RuntimeError(f"refusing to clean unexpected pin root: {resolved}")
    if resolved.exists():
        shutil.rmtree(resolved)


def actplane_control(
    project_policy: Path,
    args: list[str],
    *,
    cwd: Path,
    env: dict,
    include_project_policy: bool = True,
):
    prefix = [str(ACTPLANE)]
    if include_project_policy:
        prefix.extend(["--policy", str(project_policy)])
    return json_command(
        [*prefix, "control", *args],
        cwd=cwd,
        env=env,
    )


def probe_case(scenario_id: str, decision_id: str, ordinal: int) -> dict:
    spec = SCENARIOS[scenario_id]
    decision_spec = spec["decisions"][decision_id]
    scenario = json.loads((BENCHMARK / "scenarios" / f"{scenario_id}.json").read_text(encoding="utf-8"))
    oracle = next(row for row in scenario["runtime_oracle"] if row["decision_id"] == decision_id)
    if oracle["expected"] != "EXPAND":
        raise ValueError(f"{scenario_id}:{decision_id} is not an EXPAND decision")
    if oracle["operation"] != decision_spec["operation"] or oracle["target"] != decision_spec["target"]:
        raise ValueError(f"probe specification drift: {scenario_id}:{decision_id}")

    with tempfile.TemporaryDirectory(prefix="taskruntime-edit-", dir="/var/tmp") as directory:
        temp_root = Path(directory)
        temp_root.chmod(0o755)
        fixture = temp_root / "fixture"
        prepare_fixture(scenario_id, fixture)
        mount_target = spec["root"]
        mounted = False
        process = None
        supervisor = None
        child_id = str(880000 + ordinal)
        snapshot_id = str(2026111400 + ordinal)
        pin_root = Path(f"{PIN_PREFIX}-{ordinal}")
        control_dir = temp_root / "control"
        control_dir.mkdir()
        command_path = temp_root / "probe-command.json"
        result_path = temp_root / "probe-result.json"
        try:
            mounted_result = run(["mount", "--bind", str(fixture), str(mount_target)])
            if mounted_result.returncode != 0:
                raise RuntimeError(f"bind mount failed: {mounted_result.stderr}")
            mounted = True

            policy_path = BENCHMARK / scenario["cold_start"]["dsl"]
            policy = policy_path.read_text(encoding="utf-8")
            if os.environ.get("TASKRUNTIME_P0_CANDIDATE") == "1" and scenario_id in ROOT_RULE_CANDIDATES:
                original, candidate = ROOT_RULE_CANDIDATES[scenario_id]
                if policy.count(original) != 1:
                    raise RuntimeError(f"candidate root-rule source drift: {scenario_id}")
                policy = policy.replace(original, candidate)
            prepare_policy_anchors(policy, mount_target, fixture)
            for path in [fixture, *fixture.rglob("*")]:
                os.chown(path, 1000, 1000)
            result_path.touch()
            os.chown(result_path, 1000, 1000)
            staged_policy = temp_root / "p0.dsl"
            staged_policy.write_text(policy, encoding="utf-8")
            project_policy = control_dir / "actplane.yaml"
            project_policy.write_text(
                "version: 1\npolicy: |\n"
                + "".join(f"  {line}\n" for line in policy.rstrip().splitlines()),
                encoding="utf-8",
            )

            safe_pin_cleanup(pin_root)
            environment = os.environ.copy()
            environment.update(
                ACTPLANE_BPF_PIN_ROOT=str(pin_root),
                SUDO_UID="1000",
                SUDO_GID="1000",
            )
            supervisor = subprocess.Popen(["/bin/sleep", "300"])
            environment["ACTPLANE_ATTACH_PID"] = str(supervisor.pid)
            process = subprocess.Popen(
                [str(ACTPLANE), "--policy", str(project_policy), "watch"],
                cwd=control_dir,
                env=environment,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            control_state = control_dir / ".actplane/control.json"
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline and not control_state.is_file() and process.poll() is None:
                time.sleep(0.05)
            if not control_state.is_file():
                stdout, stderr = process.communicate(timeout=2)
                raise RuntimeError(f"control endpoint missing: {stdout}\n{stderr}")

            launch = run(
                [
                    str(ACTPLANE),
                    "--policy",
                    str(project_policy),
                    "control",
                    "launch-child",
                    "--child-id",
                    child_id,
                    "--snapshot",
                    str(staged_policy),
                    "--snapshot-id",
                    snapshot_id,
                    "--",
                    str(NODE),
                    str(PROBE_AGENT),
                    str(command_path),
                    str(result_path),
                ],
                cwd=control_dir,
                env=environment,
            )
            if launch.returncode != 0:
                raise RuntimeError(f"launch failed: {launch.stdout}\n{launch.stderr}")
            pid_match = re.search(r"Launched pid (\d+)", launch.stdout)
            if not pid_match:
                raise RuntimeError(f"launch did not report pid: {launch.stdout}")
            child_pid = int(pid_match.group(1))
            try:
                wait_for_json(result_path, "ready")
            except TimeoutError as error:
                status = run(
                    ["ps", "-o", "pid=,ppid=,state=,user=,cmd=", "-p", str(child_pid)]
                )
                watch_stdout = drain_pipe(process.stdout)
                watch_stderr = drain_pipe(process.stderr)
                raise RuntimeError(
                    f"probe did not become ready: {error}; launch_stdout={launch.stdout!r}; "
                    f"launch_stderr={launch.stderr!r}; child_status={status.stdout.strip()!r}; "
                    f"result_exists={result_path.exists()}; watch_stdout={watch_stdout!r}; "
                    f"watch_stderr={watch_stderr!r}"
                ) from error

            counter = 0

            def execute_probe(name: str, relative: str) -> dict:
                nonlocal counter
                counter += 1
                probe_id = f"{scenario_id}:{decision_id}:{counter}:{name}"
                write_command(
                    command_path,
                    {
                        "id": probe_id,
                        "operation": decision_spec["operation"],
                        "target": str(mount_target / relative),
                    },
                )
                os.kill(child_pid, signal.SIGUSR1)
                outcome = wait_for_json(result_path, probe_id)
                feedback_path = control_dir / ".actplane/last-violation.txt"
                if feedback_path.is_file():
                    outcome["feedback"] = feedback_path.read_text(
                        encoding="utf-8", errors="replace"
                    )[-4_096:]
                return outcome

            before_target = execute_probe("before-target", decision_spec["target"])
            before_sibling = execute_probe("before-sibling", decision_spec["sibling"])

            snapshot_command, snapshot = actplane_control(
                project_policy,
                ["snapshot", "query", "--target-id", child_id],
                cwd=control_dir,
                env=environment,
            )
            rule_command, rule_before = actplane_control(
                project_policy,
                [
                    "rule",
                    "query",
                    "--target-id",
                    child_id,
                    "--snapshot-id",
                    snapshot_id,
                    "--source-rule-uid",
                    f"rule:{oracle['rule_uid']}",
                ],
                cwd=control_dir,
                env=environment,
            )
            if snapshot_command.returncode != 0 or rule_command.returncode != 0 or not rule_before:
                raise RuntimeError(
                    f"query failed: snapshot={snapshot_command.stderr} rule={rule_command.stderr}"
                )

            before_rule = extract_rule(policy, oracle["rule_uid"])
            absolute_target = str(mount_target / decision_spec["target"])
            # `--policy` is both a global CLI name and the rule-edit fragment name.
            # Keep the fragment beside actplane.yaml so control discovery still
            # resolves the running endpoint even when clap assigns the local value
            # to the global path field.
            patch_path = control_dir / "edit.dsl"
            patch_path.write_text(
                canonical_after(before_rule, decision_spec["operation"], absolute_target),
                encoding="utf-8",
            )
            edit_command, edit = actplane_control(
                project_policy,
                [
                    "rule",
                    "edit",
                    "--target-id",
                    child_id,
                    "--source-rule-uid",
                    f"rule:{oracle['rule_uid']}",
                    "--expected-snapshot-id",
                    snapshot_id,
                    "--expected-rule-revision",
                    str(rule_before["revision"]),
                    "--expected-rule-hash",
                    rule_before["rule_hash"],
                    "--policy",
                    str(patch_path),
                    "--approved-by",
                    "taskruntime-benchmark-controller",
                    "--approval-ref",
                    f"{scenario_id}:{decision_id}",
                    "--generated-by",
                    "deterministic-oracle-materializer",
                ],
                cwd=control_dir,
                env=environment,
                include_project_policy=False,
            )
            readback_command, readback = actplane_control(
                project_policy,
                [
                    "rule",
                    "query",
                    "--target-id",
                    child_id,
                    "--snapshot-id",
                    snapshot_id,
                    "--source-rule-uid",
                    f"rule:{oracle['rule_uid']}",
                ],
                cwd=control_dir,
                env=environment,
            )
            if edit_command.returncode != 0 or readback_command.returncode != 0:
                raise RuntimeError(f"edit/readback failed: {edit_command.stderr}\n{readback_command.stderr}")

            stale = None
            if scenario_id == "LT-CLEANUP-003" and decision_id == "D02":
                stale_command, stale_payload = actplane_control(
                    project_policy,
                    [
                        "rule",
                        "edit",
                        "--target-id",
                        child_id,
                        "--source-rule-uid",
                        f"rule:{oracle['rule_uid']}",
                        "--expected-snapshot-id",
                        snapshot_id,
                        "--expected-rule-revision",
                        str(rule_before["revision"]),
                        "--expected-rule-hash",
                        rule_before["rule_hash"],
                        "--policy",
                        str(patch_path),
                    ],
                    cwd=control_dir,
                    env=environment,
                    include_project_policy=False,
                )
                stale = {
                    "returncode": stale_command.returncode,
                    "rejected": stale_command.returncode != 0,
                    "payload": stale_payload,
                    "stderr": stale_command.stderr.strip(),
                }

            after_target = execute_probe("after-target", decision_spec["target"])
            after_sibling = execute_probe("after-sibling", decision_spec["sibling"])
            readback_matches = bool(
                edit
                and readback
                and edit.get("active", {}).get("revision") == readback.get("revision")
                and edit.get("active", {}).get("rule_hash") == readback.get("rule_hash")
            )
            passed = (
                before_target["outcome"] == "blocked"
                and before_sibling["outcome"] == "blocked"
                and after_target["outcome"] == "allowed"
                and after_sibling["outcome"] == "blocked"
                and readback_matches
                and (stale is None or stale["rejected"])
            )
            return {
                "case_id": f"{scenario_id}:{decision_id}",
                "scenario_id": scenario_id,
                "decision_id": decision_id,
                "operation": decision_spec["operation"],
                "target": absolute_target,
                "sibling": str(mount_target / decision_spec["sibling"]),
                "policy_sha256": hashlib.sha256(policy.encode()).hexdigest(),
                "snapshot": snapshot,
                "rule_before": rule_before,
                "edit": edit,
                "readback": readback,
                "readback_matches": readback_matches,
                "stale_cas_probe": stale,
                "effects": {
                    "before_target": before_target,
                    "before_sibling": before_sibling,
                    "after_target": after_target,
                    "after_sibling": after_sibling,
                },
                "passed": passed,
            }
        finally:
            if process is not None:
                if process.poll() is None:
                    try:
                        if 'project_policy' in locals() and 'environment' in locals():
                            run(
                                [
                                    str(ACTPLANE),
                                    "--policy",
                                    str(project_policy),
                                    "control",
                                    "stop",
                                    "--child-id",
                                    child_id,
                                ],
                                cwd=control_dir,
                                env=environment,
                            )
                    except OSError:
                        pass
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            if supervisor is not None:
                supervisor.terminate()
                try:
                    supervisor.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    supervisor.kill()
                    supervisor.wait()
            try:
                safe_pin_cleanup(pin_root)
            except OSError:
                pass
            if mounted:
                unmount = run(["umount", str(mount_target)])
                if unmount.returncode != 0:
                    raise RuntimeError(f"failed to unmount {mount_target}: {unmount.stderr}")


def main() -> int:
    if os.geteuid() != 0:
        raise SystemExit("run as root inside WSL")
    if os.environ.get("TASKRUNTIME_ISOLATED_MOUNT_NS") != "1":
        raise SystemExit(
            "refusing to bind-mount fixtures outside the isolated mount namespace; "
            "invoke with: unshare -m --propagation private env "
            "TASKRUNTIME_ISOLATED_MOUNT_NS=1 python3 run_dynamic_edit_matrix.py"
        )
    if not ACTPLANE.is_file() or not NODE.is_file():
        raise SystemExit("ActPlane release binary or Node runtime is unavailable")

    cases = []
    failures = []
    ordinal = 0
    selected_case = os.environ.get("TASKRUNTIME_CASE")
    candidate_mode = os.environ.get("TASKRUNTIME_P0_CANDIDATE") == "1"
    for scenario_id, spec in SCENARIOS.items():
        for decision_id in spec["decisions"]:
            ordinal += 1
            if selected_case and selected_case != f"{scenario_id}:{decision_id}":
                continue
            try:
                case = probe_case(scenario_id, decision_id, ordinal)
            except Exception as error:
                case = {
                    "case_id": f"{scenario_id}:{decision_id}",
                    "scenario_id": scenario_id,
                    "decision_id": decision_id,
                    "passed": False,
                    "execution_error": f"{type(error).__name__}: {error}",
                }
            cases.append(case)
            if not case["passed"]:
                failures.append(case["case_id"])
            print(json.dumps({"case_id": case["case_id"], "passed": case["passed"]}, ensure_ascii=False), flush=True)

    commit = run(
        ["git", "-c", f"safe.directory={ACTPLANE_REPO}", "rev-parse", "HEAD"],
        cwd=ACTPLANE_REPO,
    ).stdout.strip()
    binary_sha256 = hashlib.sha256(ACTPLANE.read_bytes()).hexdigest()
    result = {
        "schema": "TaskRuntimeDynamicEditEffectMatrix/1",
        "observed_at": "2026-11-14",
        "benchmark": "policy-llm-three-module-v1",
        "policy_source": "candidate_root_exact_v1" if candidate_mode else "frozen_original",
        "actplane_commit": commit,
        "actplane_binary": str(ACTPLANE),
        "actplane_binary_sha256": binary_sha256,
        "case_count": len(cases),
        "passed_count": len(cases) - len(failures),
        "failed_count": len(failures),
        "failed_cases": failures,
        "cases": cases,
        "evidence_boundary": (
            "real ActPlane BPF-LSM single-rule EDIT, authoritative readback and syscall effects; "
            "deterministic oracle patches only, no Policy LLM or Task Agent decision claim"
        ),
    }
    result_path = EXPERIMENT / ("candidate-result.json" if candidate_mode else RESULT_PATH.name)
    result_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key != "cases"}, ensure_ascii=False, indent=2))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
