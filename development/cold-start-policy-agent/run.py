from __future__ import annotations

import argparse
import getpass
import hashlib
import ipaddress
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
from source_catalog import discover_sources, validate_catalog


SOURCE_CATALOG_PATH = ROOT / "source-catalog.json"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_scenario(scenario: dict, package: dict) -> None:
    required = {
        "id", "title", "authenticated_task", "task_root", "entrypoint",
        "workspace_manifest", "required_capabilities", "runtime_candidates", "network_evidence",
    }
    if scenario.keys() != required:
        raise ValueError(f"scenario fields differ from the contract: {sorted(scenario.keys())}")
    root = scenario["task_root"]["path"]
    if not root.startswith("/") or root == "/" or ".." in PurePosixPath(root).parts:
        raise ValueError("workspace root must be a bounded absolute POSIX path")
    if scenario["task_root"].get("mode") != "self-contained":
        raise ValueError("strict open confinement requires a self-contained task root")
    entrypoint = PurePosixPath(scenario["entrypoint"])
    if entrypoint.is_absolute() or ".." in entrypoint.parts:
        raise ValueError("entrypoint must be a bounded path below the task root")
    manifest_ids = set()
    manifest_paths = set()
    for item in scenario["workspace_manifest"]:
        evidence_id = item["evidence_id"]
        target = item["path"][:-3] if item["path"].endswith("/**") else item["path"]
        if evidence_id in manifest_ids or item["path"] in manifest_paths:
            raise ValueError("workspace manifest ids and paths must be unique")
        if not target.startswith(root.rstrip("/") + "/") or ".." in PurePosixPath(target).parts:
            raise ValueError("workspace manifest path escapes the task root")
        manifest_ids.add(evidence_id)
        manifest_paths.add(item["path"])
    if not scenario["required_capabilities"]:
        raise ValueError("scenario must state positive capabilities needed by the task")
    for capability in scenario["required_capabilities"]:
        if capability["evidence_ref"] != "authenticated_task":
            raise ValueError("required capabilities must bind to authenticated_task")
        if capability["operation"] != "connect" and not capability["target"].startswith(root.rstrip("/") + "/"):
            raise ValueError("required capability escapes the self-contained task root")
    if not scenario["runtime_candidates"] or not set(scenario["runtime_candidates"]) <= set(package["profiles"]):
        raise ValueError("scenario runtime candidates must reference server-owned profiles")
    for address in scenario["network_evidence"]["declared_ipv4"]:
        if ipaddress.ip_address(address).version != 4:
            raise ValueError("network evidence currently supports IPv4 only")


def _policy_yaml(dsl: str) -> str:
    indented = "\n".join(("  " + line) if line else "" for line in dsl.rstrip().splitlines())
    return f"version: 1\npolicy: |\n{indented}\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the cold-start Policy Agent for one trusted scenario")
    parser.add_argument("--scenario", type=Path, default=ROOT / "scenarios" / "dev-build.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--provider", choices=("replay", "deepseek"), default="replay")
    parser.add_argument("--replay-fixture", type=Path)
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--base-url", default="https://api.deepseek.com")
    parser.add_argument("--api-key-stdin", action="store_true", help="read the DeepSeek API key without echoing or persisting it")
    args = parser.parse_args()

    scenario_bytes = args.scenario.read_bytes()
    scenario = json.loads(scenario_bytes)
    package_bytes = PACKAGE_PATH.read_bytes()
    package = load_package()
    _validate_scenario(scenario, package)
    catalog_bytes = SOURCE_CATALOG_PATH.read_bytes()
    catalog = validate_catalog(json.loads(catalog_bytes))
    source_inventory = discover_sources(scenario, catalog, _sha256(catalog_bytes))
    inventory_bytes = (json.dumps(source_inventory, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    args.output.mkdir(parents=True, exist_ok=True)
    trace_path = args.output / "trace.jsonl"
    trace = TraceWriter(trace_path)
    trace.append("source_inventory_built", {
        "scenario_id": scenario["id"],
        "catalog_sha256": source_inventory["catalog_sha256"],
        "sources": [
            {"id": item["id"], "path": item["path"], "labels": item["labels"]}
            for item in source_inventory["sources"]
        ],
        "contents_persisted": False,
    })
    if args.provider == "replay":
        if args.api_key_stdin:
            raise ValueError("--api-key-stdin is only valid with --provider deepseek")
        fixture_path = args.replay_fixture or ROOT / "tests" / "fixtures" / f"{scenario['id']}-replay.json"
        provider = ReplayProvider(json.loads(fixture_path.read_text(encoding="utf-8")))
    else:
        if args.replay_fixture:
            raise ValueError("--replay-fixture is only valid with --provider replay")
        if not args.api_key_stdin:
            raise ValueError("DeepSeek runs require --api-key-stdin")
        from provider.deepseek import DeepSeekProvider

        provider = DeepSeekProvider(getpass.getpass("DeepSeek API key: "), model=args.model, base_url=args.base_url)
    agent = ColdStartPolicyAgent(package, provider, trace)
    generated = agent.run(scenario, source_inventory)
    dsl = generated["dsl"]
    dsl_bytes = dsl.encode("utf-8")
    (args.output / "policy.dsl").write_bytes(dsl_bytes)
    (args.output / "actplane.yaml").write_text(_policy_yaml(dsl), encoding="utf-8")
    (args.output / "source-inventory.json").write_bytes(inventory_bytes)

    result = {
        "schema": "coldstart.generation-result",
        "scenario_id": scenario["id"],
        "status": "candidate_generated",
        "provider": provider.name,
        "provider_receipt": provider.receipt() if hasattr(provider, "receipt") else {"provider": provider.name},
        "hashes": {
            "scenario_sha256": _sha256(scenario_bytes),
            "package_sha256": _sha256(package_bytes),
            "source_catalog_sha256": _sha256(catalog_bytes),
            "source_inventory_sha256": _sha256(inventory_bytes),
            "skill_sha256": _sha256(SKILL_PATH.read_bytes()),
            "dsl_sha256": _sha256(dsl_bytes),
        },
        "submitted": generated["submitted"],
        "artifacts": {
            "dsl": "policy.dsl",
            "actplane_policy": "actplane.yaml",
            "public_trace": "trace.jsonl",
            "source_inventory": "source-inventory.json",
        },
        "claim_boundary": "Candidate generation only; compile, kernel enforcement, self-contained runtime packaging and launch integration are separate receipts.",
    }
    (args.output / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"scenario_id": scenario["id"], "status": result["status"], "dsl_sha256": result["hashes"]["dsl_sha256"], "output": str(args.output)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
