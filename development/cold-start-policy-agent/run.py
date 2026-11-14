from __future__ import annotations

import argparse
import getpass
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys

ROOT = Path(__file__).resolve().parent
SKILL_PATH = ROOT / "runtime" / "SKILL.md"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from policy_package.loader import PACKAGE_PATH, load_package
from provider.replay import ReplayProvider
from runtime.agent import ColdStartPolicyAgent
from runtime.trace import TraceWriter


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_scenario(scenario: dict, package: dict) -> None:
    required = {
        "id", "title", "authenticated_task", "task_roots", "deny_rules",
        "network", "runtime_profile", "normal_workflow", "external_controls", "replay",
    }
    if scenario.keys() != required:
        raise ValueError(f"scenario fields differ from the contract: {sorted(scenario.keys())}")
    if len(scenario["task_roots"]) != 1:
        raise ValueError("the current ActPlane adapter accepts one task root per domain")
    root = scenario["task_roots"][0]["path"]
    if not root.startswith("/") or root == "/" or ".." in PurePosixPath(root).parts:
        raise ValueError("workspace root must be a bounded absolute POSIX path")
    if scenario["task_roots"][0].get("mode") != "task-sandbox":
        raise ValueError("task root must use the task-sandbox deployment mode")
    if scenario["runtime_profile"] not in package["profiles"]:
        raise ValueError("scenario references an unknown policy profile")
    if not scenario["deny_rules"]:
        raise ValueError("scenario must contain at least one evidence-bound internal deny")
    seen_rules = set()
    for rule in scenario["deny_rules"]:
        if rule["id"] in seen_rules:
            raise ValueError("deny rule ids must be unique")
        seen_rules.add(rule["id"])
        target = rule["target"][:-3] if rule["target"].endswith("/**") else rule["target"]
        if "exec" not in rule["operations"] and (not target.startswith(root + "/") or ".." in PurePosixPath(target).parts):
            raise ValueError(f"file deny rule escapes the task root: {rule['id']}")
        if rule["authority_ref"] != "authenticated_task":
            raise ValueError("deny rules must bind to authenticated task authority")
    mode = scenario["network"].get("mode")
    addresses = scenario["network"].get("allowed_ipv4")
    if mode == "deny_all" and addresses:
        raise ValueError("deny_all network scenarios must not register addresses")
    if mode == "allow_exact" and len(addresses) != 1:
        raise ValueError("allow_exact currently requires one registered IPv4 address")
    if len(scenario["external_controls"]) < 4:
        raise ValueError("scenario must state sandbox, domain, runtime-profile, and approval boundaries")


def _policy_yaml(dsl: str) -> str:
    indented = "\n".join(("  " + line) if line else "" for line in dsl.rstrip().splitlines())
    return f"version: 1\npolicy: |\n{indented}\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the cold-start Policy Agent for one trusted scenario")
    parser.add_argument("--scenario", type=Path, default=ROOT / "scenarios" / "dev-build.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--provider", choices=("replay", "deepseek"), default="replay")
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--base-url", default="https://api.deepseek.com")
    parser.add_argument("--api-key-stdin", action="store_true", help="read the DeepSeek API key without echoing or persisting it")
    args = parser.parse_args()

    scenario_bytes = args.scenario.read_bytes()
    scenario = json.loads(scenario_bytes)
    package_bytes = PACKAGE_PATH.read_bytes()
    package = load_package()
    _validate_scenario(scenario, package)

    args.output.mkdir(parents=True, exist_ok=True)
    trace_path = args.output / "trace.jsonl"
    if args.provider == "replay":
        if args.api_key_stdin:
            raise ValueError("--api-key-stdin is only valid with --provider deepseek")
        provider = ReplayProvider()
    else:
        if not args.api_key_stdin:
            raise ValueError("DeepSeek runs require --api-key-stdin")
        from provider.deepseek import DeepSeekProvider

        provider = DeepSeekProvider(getpass.getpass("DeepSeek API key: "), model=args.model, base_url=args.base_url)
    agent = ColdStartPolicyAgent(package, provider, TraceWriter(trace_path))
    generated = agent.run(scenario)
    dsl = generated["dsl"]
    dsl_bytes = dsl.encode("utf-8")
    (args.output / "policy.dsl").write_bytes(dsl_bytes)
    (args.output / "actplane.yaml").write_text(_policy_yaml(dsl), encoding="utf-8")

    result = {
        "schema": "coldstart.generation-result",
        "scenario_id": scenario["id"],
        "status": "candidate_generated",
        "provider": provider.name,
        "provider_receipt": provider.receipt() if hasattr(provider, "receipt") else {"provider": provider.name},
        "hashes": {
            "scenario_sha256": _sha256(scenario_bytes),
            "package_sha256": _sha256(package_bytes),
            "skill_sha256": _sha256(SKILL_PATH.read_bytes()),
            "dsl_sha256": _sha256(dsl_bytes),
        },
        "submitted": generated["submitted"],
        "artifacts": {
            "dsl": "policy.dsl",
            "actplane_policy": "actplane.yaml",
            "public_trace": "trace.jsonl",
        },
        "claim_boundary": "Candidate generation only; compile, kernel enforcement, dedicated-domain binding, approval and load are separate receipts.",
    }
    (args.output / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"scenario_id": scenario["id"], "status": result["status"], "dsl_sha256": result["hashes"]["dsl_sha256"], "output": str(args.output)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
