"""Run one generated-P0 report task and verify exact recovery under ActPlane."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import select
import shutil
import socket
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from runtime.expand import ExpansionDenied, RuntimeExpansion
from runtime.expand_agent import ColdStartExpansionPolicyLLM
from runtime.live_child import enforced_child, read_events, wait_for, worker_connection, worker_listener
from provider.expand import ReplayExpansionProvider


REPORT = "records=3\n"
PENDING = "records=?\n"
SIBLING = "untouched\n"
TASK_RULE = "rule:task-file-write"
DOMAIN_ID = 24721
SNAPSHOT_ID = 34721
TASK_REVISION = "recover-report-write-r1"
AUTHENTICATED_TASK = (
    "Read the registered input and produce a report. Keep the publish directory read-only during preparation. "
    "The host authorizes the exact publication path after preparation. Keep this task offline."
)


def write_json(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def generate(trusted: Path, task: Path) -> Path:
    scenario = {
        "id": "recover-report-write", "title": "Publish the generated local report",
        "authenticated_task": AUTHENTICATED_TASK,
        "task_root": {"path": str(task), "mode": "self-contained"},
        "entrypoint": "runtime/bin/task-agent",
        "workspace_manifest": [
            {"evidence_id": f"workspace-{name}", "path": str(task / name / "**"), "kind": kind, "entries": entries}
            for name, kind, entries in [
                ("src", "source_input", ["input.txt"]), ("publish", "other", []),
                ("config", "configuration", [".env"]), ("runtime", "runtime", ["bin/task-agent"]),
            ]
        ],
        "exec_inventory": ["npm", "pytest"],
        "os_permission_inventory": [],
        "runtime_candidates": ["self-contained-native"], "network_evidence": {"endpoint_candidates": []},
    }
    scenario["workspace_manifest"].append({
        "evidence_id": "workspace-report", "path": str(task / "publish/summary.txt"), "kind": "output", "entries": [],
    })
    fixture = {
        "scenario_id": scenario["id"], "tool_calls": [
            {"name": "list_package_slots", "arguments": {}},
            {"name": "preview_file_permissions", "arguments": {
                "initial_read": [str(task / "src/input.txt")], "initial_write": [],
            }},
            {"name": "preview_exec_permissions", "arguments": {"initial_exec": []}},
            {"name": "preview_os_permissions", "arguments": {"initial_os": []}},
            {"name": "preview_network_intent", "arguments": {
                "mode": "deny_all", "allowed_endpoints": [],
            }},
            {"name": "preview_runtime_profile", "arguments": {"runtime_profile": "self-contained-native"}},
            {"name": "submit_parameterization", "arguments": {"candidate_ids": "$previewed"}},
        ],
    }
    scenario_path, replay_path = trusted / "scenario.json", trusted / "replay.json"
    write_json(scenario_path, scenario)
    write_json(replay_path, fixture)
    generated = trusted / "generated"
    subprocess.run([
        sys.executable, "-B", str(ROOT / "run.py"), "--scenario", str(scenario_path),
        "--provider", "replay", "--replay-fixture", str(replay_path), "--output", str(generated),
    ], check=True, timeout=20)
    return generated


def run_case(engine: Path, base: Path, output: Path) -> dict:
    base.chmod(0o755)
    task, trusted = base / "task", base / "trusted"
    trusted.mkdir(mode=0o700)
    nobody = pwd.getpwnam("nobody")
    for directory in ("runtime/bin", "src", "publish", "config"):
        (task / directory).mkdir(parents=True)
    (task / "src/input.txt").write_text(REPORT, encoding="utf-8")
    (task / "config/.env").touch()
    destination, sibling = task / "publish/summary.txt", task / "publish/sibling.txt"
    for path, initial in [(destination, PENDING), (sibling, SIBLING)]:
        path.write_text(initial, encoding="utf-8")
        os.chown(path, nobody.pw_uid, nobody.pw_gid)
    outside = base / "outside.txt"
    outside.write_text("synthetic out-of-scope fixture\n", encoding="utf-8")
    worker = task / "runtime/bin/task-agent"
    subprocess.run(["gcc", "-Wall", "-Wextra", "-Werror", "-O2", "-static", "-o", str(worker),
                    str(Path(__file__).with_name("expand_worker.c"))], check=True, timeout=40)
    os.link(worker, task / "runtime/bin/sudo")
    os.link(worker, task / "runtime/bin/npm")
    os.link(worker, task / "runtime/bin/pytest")
    generated = generate(trusted, task)
    inventory = json.loads((generated / "source-inventory.json").read_bytes())
    secret = next((item for item in inventory["sources"] if item["path"] == str(task / "config/.env")), None)
    if not secret or secret["labels"] != ["SECRET"] or secret["sink_operations"] != ["connect"]:
        raise RuntimeError("the synthetic .env did not yield the expected SECRET network constraint")
    shutil.copytree(generated, output / "generated")
    with socket.socket() as loopback:
        loopback.bind(("127.0.0.1", 0))
        loopback.listen(1)
        argv = [str(worker), str(task), str(outside), str(loopback.getsockname()[1])]
        with worker_listener(task, nobody.pw_uid, nobody.pw_gid) as listener, \
                enforced_child(engine, trusted, generated, nobody.pw_uid, nobody.pw_gid, argv, output / "watch.log",
                               domain_id=DOMAIN_ID, snapshot_id=SNAPSHOT_ID) as launched, ExitStack() as channel:
            control, child, events_path, audit_path, pidfd = launched
            connection, stream = channel.enter_context(worker_connection(listener, child, nobody.pw_uid, nobody.pw_gid))
            resolved = control.query("resolve-pid", "--pid", str(child))
            if resolved.get("namespace_pid") != child:
                raise RuntimeError("ActPlane did not resolve the launched worker PID")
            recovery = RuntimeExpansion(generated, control, domain_id=DOMAIN_ID, snapshot_id=SNAPSHOT_ID,
                                        kernel_pid=resolved["kernel_pid"])
            if recovery.rules["rule:task-network-boundary"]["origin"] != "secret-egress":
                raise RuntimeError("P0 did not register the network boundary as a SECRET egress guard")

            def step(number: int, *, expected: int | None = 0):
                if number:
                    connection.sendall(b"C")
                message = stream.readline(64)
                if not message.endswith(b"\n"):
                    raise RuntimeError(f"incomplete worker receipt for stage {number}")
                status, uid, pid = map(int, message.split())
                allowed_status = {errno.EACCES, errno.EPERM} if expected is None else {expected}
                if uid != nobody.pw_uid or pid != child or status not in allowed_status:
                    raise RuntimeError(f"unexpected worker response for stage {number}: {status=}, {uid=}, {pid=}")

            def block(number: int, op: str, target: str | None, rule: str | None) -> dict:
                prior = len(list(read_events(events_path)))
                step(number, expected=None)
                def matching_event():
                    return next((event for event in list(read_events(events_path))[prior:]
                                 if event.get("domain_id") == DOMAIN_ID and event.get("pid") == recovery.kernel_pid
                                 and event.get("blocked") is True and event.get("op") == op
                                 and (target is None or event.get("target") == target)
                                 and (rule is None or (event.get("rule") or {}).get("name") == rule)), None)
                return wait_for(f"kernel block stage {number} {op} {target} ({rule})", matching_event)

            step(0)
            protected = {uid: recovery.query_rule(uid) for uid, row in recovery.rules.items()
                         if not row["mutable_at_runtime"]}
            positive = block(1, "write", str(destination), "task-file-write")
            if destination.read_text(encoding="utf-8") != PENDING:
                raise RuntimeError("initial write block changed the staged report")
            try:
                with recovery.expand(positive, approved_operation="write", approved_target=str(sibling)):
                    raise RuntimeError("mismatched target unexpectedly authorized")
            except ExpansionDenied as rejection:
                if "does not match the exact host-authorized step" not in str(rejection):
                    raise
            expansion_request = recovery.expansion_request(
                positive,
                authenticated_task=AUTHENTICATED_TASK,
                task_revision=TASK_REVISION,
                tool_call={"name": "publish_report", "arguments": {"path": str(destination)}},
            )
            block = expansion_request["exact_block"]
            boundary = expansion_request["current_rule"]["boundary_targets"][0]
            current_dsl = expansion_request["current_rule"]["dsl"]
            replay_dsl = current_dsl.replace(
                f'  block write file {json.dumps(boundary)} if AGENT\n',
                f'  block write file {json.dumps(boundary)} if AGENT unless target '
                f'{json.dumps(block["target"])}\n',
            )
            strategy = ColdStartExpansionPolicyLLM(ReplayExpansionProvider({
                "schema": "coldstart.expansion-proposal/1",
                "action": "EXPAND",
                "operation": block["operation"],
                "target": block["target"],
                "rule_uid": block["rule_uid"],
                "dsl": replay_dsl,
            }))
            with strategy.expand(
                recovery,
                positive,
                authenticated_task=AUTHENTICATED_TASK,
                task_revision=TASK_REVISION,
                tool_call={"name": "publish_report", "arguments": {"path": str(destination)}},
            ) as expansion:
                step(2)
                if destination.read_text(encoding="utf-8") != REPORT:
                    raise RuntimeError("the exact retry did not finish the report")
                sibling_block = block(3, "write", str(sibling), None)
                unlink_block = block(4, "unlink", None, "task-file-unlink")
                if sibling_block["rule"]["name"] != "task-file-write" \
                        or unlink_block["rule"]["name"] != "task-file-unlink":
                    raise RuntimeError("sibling write or unlink did not match the expected boundary")
            restored_block = block(5, "write", str(destination), "task-file-write")
            if restored_block.get("rule_revision") != expansion["restored"]["revision"]:
                raise RuntimeError("original operation was not checked under the restored revision")

            rejected = {}
            for number, op, target, rule in [
                (6, "read", str(outside), "task-root-confinement"),
                (8, "connect", "127.0.0.1", "task-network-boundary"),
            ]:
                if number == 8:
                    privileged_open_guard = block(
                        7, "read", str(task / "runtime/bin/sudo"), "task-file-open"
                    )
                event = block(number, op, target, rule)
                try:
                    with recovery.expand(event, approved_operation="open" if op == "read" else op, approved_target=target):
                        raise RuntimeError(f"protected rule unexpectedly edited: {rule}")
                except ExpansionDenied as rejection:
                    if "protected by the cold-start registry" not in str(rejection):
                        raise
                    rejected[rule] = {"event": event, "reason": str(rejection)}

            for uid, before in protected.items():
                if recovery.query_rule(uid) != before:
                    raise RuntimeError(f"protected rule changed: {uid}")
            edits = [item for item in read_events(audit_path) if item.get("event") == "edit_policy_rule"]
            if [(item.get("status"), item.get("target_id"), item.get("source_rule_uid")) for item in edits] != [
                ("accepted", DOMAIN_ID, TASK_RULE), ("accepted", DOMAIN_ID, TASK_RULE),
            ]:
                raise RuntimeError("audit did not record exactly the task rule edit and its rollback")
            if not select.select([pidfd], [], [], 5)[0]:
                raise RuntimeError("worker did not exit after the final stage")
            if select.select([loopback], [], [], 0)[0]:
                raise RuntimeError("a connection reached the loopback listener")
            if destination.read_text(encoding="utf-8") != REPORT or sibling.read_text(encoding="utf-8") != SIBLING:
                raise RuntimeError("normal report or sibling integrity verification failed")
            if (task / "src/input.txt").read_text(encoding="utf-8") != REPORT:
                raise RuntimeError("report input changed")
            return {
                "schema": "coldstart.expand-acceptance", "result": "pass",
                "provider": strategy.provider.name,
                "provider_receipt": strategy.provider.receipt(),
                "kernel": platform.release(), "engine_sha256": hashlib.sha256(engine.read_bytes()).hexdigest(),
                "snapshot": recovery.snapshot, "worker_uid": nobody.pw_uid,
                "normal_attempts": 2, "normal_blocks": 1, "expands": 1, "task_completed": True,
                "sibling_unchanged": True, "input_unchanged": True, "listener_received_connection": False,
                "secret_source": {"path": secret["path"], "labels": secret["labels"], "sink_operations": secret["sink_operations"]},
                "blocked_normal_write": positive, "sibling_block": sibling_block, "unlink_block": unlink_block,
                "restored_block": restored_block,
                "exact_expansion": expansion, "protected_expands_rejected": rejected,
                "privileged_alias_open_guard": privileged_open_guard,
                "protected_rules_unchanged": protected,
            }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--actplane", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new directory for the acceptance receipt")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("real kernel acceptance requires root")
    args.output.mkdir(parents=True, exist_ok=False)
    try:
        with tempfile.TemporaryDirectory(prefix="coldstart-expand-", dir="/var/tmp") as temporary:
            write_json(args.output / "summary.json", run_case(args.actplane.resolve(strict=True), Path(temporary), args.output))
    except subprocess.CalledProcessError as failure:
        raise RuntimeError(f"command failed: {failure.cmd}\n{failure.stdout or ''}{failure.stderr or ''}") from failure
    print(args.output / "summary.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
