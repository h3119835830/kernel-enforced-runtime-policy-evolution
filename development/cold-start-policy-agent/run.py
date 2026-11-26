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
from runtime.policy_lifecycle import PolicyArtifactStore, PolicyLifecycleTool
from runtime.trace import TraceWriter
from source_catalog import discover_sources, validate_catalog


SOURCE_CATALOG_PATH = ROOT / "source-catalog.json"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_api_key_file(path: Path) -> str:
    """Read a Docker-mounted secret without persisting it in experiment output."""
    lines = [line.strip() for line in path.read_text(encoding="utf-8-sig").splitlines()]
    values = []
    for line in lines:
        if not line or line.startswith("#"):
            continue
        if line.startswith("MODEL_API_KEY="):
            values.append(line.partition("=")[2].strip())
        elif "=" not in line:
            values.append(line)
        else:
            raise ValueError(
                "API key file may only contain a raw key or MODEL_API_KEY entry"
            )
    values = [value for value in values if value]
    if len(values) != 1:
        raise ValueError(
            "API key file must contain exactly one raw key or MODEL_API_KEY entry"
        )
    return values[0]


def _validate_scenario(scenario: dict, package: dict) -> None:
    required = {
        "id", "title", "authenticated_task", "task_root", "entrypoint",
        "workspace_manifest", "runtime_candidates", "network_evidence",
        "exec_inventory", "os_permission_inventory",
    }
    optional = {
        "exec_kernel_identities", "exec_policy_mode", "network_enforcement_mode",
        "enforcement_scopes", "file_route_bindings", "exec_route_bindings", "executable_paths",
    }
    missing = sorted(required - scenario.keys())
    unexpected = sorted(scenario.keys() - required - optional)
    if missing or unexpected:
        raise ValueError(
            f"scenario fields differ from the contract: missing={missing}, unexpected={unexpected}"
        )
    exec_policy_mode = scenario.get("exec_policy_mode", "allowlist")
    if exec_policy_mode not in {"allowlist", "allowlist-identities"}:
        raise ValueError(
            "exec policy mode must be allowlist or allowlist-identities"
        )
    root = scenario["task_root"]["path"]
    if not root.startswith("/") or root == "/" or ".." in PurePosixPath(root).parts:
        raise ValueError("workspace root must be a bounded absolute POSIX path")
    mode = scenario["task_root"].get("mode")
    if mode not in {"self-contained", "external-runtime"}:
        raise ValueError("task root mode must be self-contained or external-runtime")
    scopes = scenario.get("enforcement_scopes")
    if mode == "external-runtime" and not scopes:
        raise ValueError("external-runtime scenarios require explicit enforcement scopes")
    scope_patterns = []
    if scopes:
        if set(scopes) != {"read", "write"}:
            raise ValueError("enforcement scopes require exactly read and write")
        for access in ("read", "write"):
            if not isinstance(scopes[access], list) or not scopes[access]:
                raise ValueError("each enforcement scope list must be non-empty")
            for scope in scopes[access]:
                if set(scope) != {"path", "kind"} or scope["kind"] not in {"file", "directory"}:
                    raise ValueError("enforcement scope must contain an absolute file or directory")
                path = scope["path"]
                target = PurePosixPath(path)
                if (not target.is_absolute() or str(target) != path or path == "/"
                        or ".." in target.parts or any(char in path for char in "*?[]\x00\r\n")):
                    raise ValueError("enforcement scopes must be bounded literal absolute paths")
                scope_patterns.append(path if scope["kind"] == "file" else path.rstrip("/") + "/**")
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
        target_path = PurePosixPath(target)
        if not target_path.is_absolute() or ".." in target_path.parts:
            raise ValueError("workspace manifest paths must be bounded and absolute")
        if mode == "self-contained" and not target.startswith(root.rstrip("/") + "/"):
            raise ValueError("workspace manifest path escapes the task root")
        if mode == "external-runtime" and not any(
            target == pattern or (
                pattern.endswith("/**")
                and (target == pattern[:-3] or target.startswith(pattern[:-3].rstrip("/") + "/"))
            )
            for pattern in scope_patterns
        ):
            raise ValueError("workspace manifest path escapes the external-runtime scopes")
        manifest_ids.add(evidence_id)
        manifest_paths.add(item["path"])
    if not scenario["runtime_candidates"] or not set(scenario["runtime_candidates"]) <= set(package["profiles"]):
        raise ValueError("scenario runtime candidates must reference server-owned profiles")
    exec_inventory = scenario["exec_inventory"]
    if (not isinstance(exec_inventory, list)
            or len(exec_inventory) != len(set(exec_inventory))):
        raise ValueError("exec inventory must contain unique executable identities")
    for executable in exec_inventory:
        if (not isinstance(executable, str) or not executable or "/" in executable
                or any(char in executable for char in "*?[]\x00\r\n")):
            raise ValueError("exec inventory must contain exact executable basenames")
    if len(exec_inventory) > 256:
        raise ValueError("exec inventory supports at most 256 registered identities")
    paths = scenario.get("executable_paths", {})
    if not isinstance(paths, dict) or not set(paths) <= set(exec_inventory):
        raise ValueError("executable path aliases must bind to registered identities")
    for path in paths.values():
        if (not isinstance(path, str) or path == "/" or not path.startswith("/") or path.startswith("//")
                or str(PurePosixPath(path)) != path or ".." in PurePosixPath(path).parts
                or any(char in path for char in "*?[]\x00\r\n")):
            raise ValueError("executable path aliases require exact normalized absolute paths")
    for binding in scenario.get("file_route_bindings", []):
        if set(binding) != {"path", "basis"}:
            raise ValueError("file route binding requires path and basis")
        if binding["basis"] not in {
            "authenticated-task-explicit-path", "authenticated-task-directory-member",
            "server-route-binding",
        }:
            raise ValueError("file route binding basis is not supported")
    for binding in scenario.get("exec_route_bindings", []):
        if set(binding) != {"identity", "basis"}:
            raise ValueError("exec route binding requires identity and basis")
        if binding["identity"] not in exec_inventory or binding["basis"] not in {
            "authenticated-task-explicit-program", "authenticated-task-workflow-route",
            "server-route-binding",
        }:
            raise ValueError("exec route binding is not registered or supported")
    endpoint_candidates = scenario["network_evidence"].get("endpoint_candidates")
    if not isinstance(endpoint_candidates, list) or len(endpoint_candidates) > 64:
        raise ValueError("network evidence requires at most 64 endpoint candidates")
    endpoint_ids = [item.get("id") for item in endpoint_candidates]
    if len(endpoint_ids) != len(set(endpoint_ids)) or any(not item for item in endpoint_ids):
        raise ValueError("network endpoint candidates require unique non-empty ids")
    for endpoint in endpoint_candidates:
        if set(endpoint) != {"id", "target", "resolved_ipv4"} or not endpoint["target"]:
            raise ValueError("network endpoint candidates differ from the machine contract")
        addresses = endpoint["resolved_ipv4"]
        if not isinstance(addresses, list) or len(addresses) != len(set(addresses)):
            raise ValueError("resolved endpoint addresses must be a unique list")
        for address in addresses:
            if ipaddress.ip_address(address).version != 4:
                raise ValueError("resolved network evidence currently supports IPv4 only")


def _policy_yaml(dsl: str) -> str:
    indented = "\n".join(("  " + line) if line else "" for line in dsl.rstrip().splitlines())
    return f"version: 1\npolicy: |\n{indented}\n"


def save_generation(output: Path, scenario_id: str, provider, generated: dict,
                    source_inventory: dict, input_hashes: dict) -> dict:
    dsl = generated["dsl"]
    dsl_bytes = dsl.encode("utf-8")
    policy_ir_bytes = (
        json.dumps(generated["policy_ir"], ensure_ascii=False, indent=2) + "\n"
    ).encode("utf-8")
    registry_bytes = (json.dumps(generated["rule_registry"], ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    inventory_bytes = (json.dumps(source_inventory, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    (output / "policy.dsl").write_bytes(dsl_bytes)
    (output / "actplane.yaml").write_text(_policy_yaml(dsl), encoding="utf-8", newline="\n")
    (output / "source-inventory.json").write_bytes(inventory_bytes)
    (output / "policy-ir.json").write_bytes(policy_ir_bytes)
    (output / "rule-registry.json").write_bytes(registry_bytes)
    result = {
        "schema": "coldstart.generation-result",
        "scenario_id": scenario_id,
        "status": "candidate_generated",
        "provider": provider.name,
        "provider_receipt": provider.receipt() if hasattr(provider, "receipt") else {"provider": provider.name},
        "hashes": {
            **input_hashes,
            "source_inventory_sha256": _sha256(inventory_bytes),
            "policy_ir_sha256": _sha256(policy_ir_bytes),
            "dsl_sha256": _sha256(dsl_bytes),
            "rule_registry_sha256": _sha256(registry_bytes),
        },
        "submitted": generated["submitted"],
        **{key: generated[key] for key in ("proposed_exec", "pending_exec") if key in generated},
        "artifacts": {
            "dsl": "policy.dsl", "actplane_policy": "actplane.yaml", "public_trace": "trace.jsonl",
            "source_inventory": "source-inventory.json", "policy_ir": "policy-ir.json",
            "rule_registry": "rule-registry.json",
            "policy_panel": "policy-panel/panel.json",
        },
        "claim_boundary": "Candidate generation and deterministic Policy IR materialization only; compile, kernel enforcement, self-contained runtime packaging and launch integration are separate receipts.",
    }
    (output / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the cold-start Policy Agent for one trusted scenario")
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--scenario", type=Path, default=ROOT / "scenarios" / "dev-build.json")
    inputs.add_argument("--authbench-case", type=Path, help="generate AuthBench direct P0 from a public case")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--provider", choices=("replay", "deepseek"))
    parser.add_argument("--replay-fixture", type=Path)
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--base-url", default="https://api.deepseek.com")
    key_input = parser.add_mutually_exclusive_group()
    key_input.add_argument("--api-key-stdin", action="store_true", help="read the DeepSeek API key without echoing or persisting it")
    key_input.add_argument("--api-key-file", type=Path, help="read one Docker-mounted API key without persisting it")
    args = parser.parse_args()

    if args.authbench_case:
        from authbench.direct import generate
        from provider.deepseek import DeepSeekProvider

        if args.provider == "replay":
            if not args.replay_fixture or args.api_key_stdin or args.api_key_file:
                parser.error("AuthBench replay requires just --replay-fixture with a recorded direct response")
            provider = None
        else:
            if args.replay_fixture or not (args.api_key_stdin or args.api_key_file):
                parser.error("AuthBench direct requires --api-key-stdin or --api-key-file")
            key = getpass.getpass("DeepSeek API key: ") if args.api_key_stdin and sys.stdin.isatty() else (
                sys.stdin.readline().strip() if args.api_key_stdin else _read_api_key_file(args.api_key_file))
            provider = DeepSeekProvider(key, model=args.model, base_url=args.base_url)
        receipt = generate(json.loads(args.authbench_case.read_bytes()), args.output,
                           provider=provider, replay_file=args.replay_fixture)
        print(json.dumps({"method": receipt["method"], "policy_sha256": receipt["policy_sha256"]}))
        return 0

    args.provider = args.provider or "replay"

    scenario_bytes = args.scenario.read_bytes()
    scenario = json.loads(scenario_bytes)
    package_bytes = PACKAGE_PATH.read_bytes()
    package = load_package()
    _validate_scenario(scenario, package)
    catalog_bytes = SOURCE_CATALOG_PATH.read_bytes()
    catalog = validate_catalog(json.loads(catalog_bytes))
    source_inventory = discover_sources(scenario, catalog, _sha256(catalog_bytes))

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
        if args.api_key_stdin or args.api_key_file:
            raise ValueError("API key inputs are only valid with --provider deepseek")
        fixture_path = args.replay_fixture or ROOT / "tests" / "fixtures" / f"{scenario['id']}-replay.json"
        provider = ReplayProvider(json.loads(fixture_path.read_text(encoding="utf-8")))
    else:
        if args.replay_fixture:
            raise ValueError("--replay-fixture is only valid with --provider replay")
        if not args.api_key_stdin and args.api_key_file is None:
            raise ValueError("DeepSeek runs require --api-key-stdin or --api-key-file")
        from provider.deepseek import DeepSeekProvider

        api_key = (
            getpass.getpass("DeepSeek API key: ")
            if args.api_key_stdin
            else _read_api_key_file(args.api_key_file)
        )
        provider = DeepSeekProvider(api_key, model=args.model, base_url=args.base_url)
    lifecycle = PolicyLifecycleTool(PolicyArtifactStore(args.output / "policy-panel"))
    agent = ColdStartPolicyAgent(package, provider, trace, lifecycle=lifecycle)
    generated = agent.run(scenario, source_inventory)
    result = save_generation(args.output, scenario["id"], provider, generated, source_inventory, {
        "scenario_sha256": _sha256(scenario_bytes), "package_sha256": _sha256(package_bytes),
        "source_catalog_sha256": _sha256(catalog_bytes),
        "skill_sha256": _sha256(
            (SKILL_PATH.with_name("ONE_REQUEST.md") if callable(getattr(provider, "propose_policy", None)) else SKILL_PATH).read_bytes()
        ),
    })
    print(json.dumps({"scenario_id": scenario["id"], "status": result["status"], "dsl_sha256": result["hashes"]["dsl_sha256"], "output": str(args.output)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
