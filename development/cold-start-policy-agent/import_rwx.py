"""Materialize an AuthBench final policy inside its clean task image."""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from policy_package.loader import load_package
from policy_package.materialize import materialize_with_registry
from run import SOURCE_CATALOG_PATH, _policy_yaml, _validate_scenario
from source_catalog import discover_sources, validate_catalog
from tools.candidate import CandidateTool
from tools.submit import submit_parameterization


# These are different builds of the same ActPlane CLI version. Their file-set
# ABIs differ. The larger profile is used only for static P0 import.
V3 = "9f6c33e43a1ad8f7bb68f9a36bc889382cbe371b75a68461c84458281f2e5aa1"
PACKED = "c878d027212057f5251834aa826262b5d3113c2a3188b8eb30b8c2a2d356a243"
EXEC_PATH = "f87e2e0b33dce85f370599a9a80d05be7df55e4f5fd94c4d7d06f532a5ade4ca"
EXPERIMENT_EXEC_PATH = "b104fbe3ff734a19a4c8c8abcfe166bbe3eb02ffa6a58db70a82b505e62dfaff"


def package_for_engine(digest: str) -> dict:
    package = load_package()
    backend = package["backend_contract"]
    if digest in (EXEC_PATH, EXPERIMENT_EXEC_PATH):
        backend.update(id="actplane-exec-path-p0", exec_identity="resolved-executable-path",
                       exec_path_max_bytes=63)
        backend["exact_target_capacity"].update(open=32, write=32, exec=64)
    elif digest == PACKED:
        backend["id"] = "actplane-packed-static-p0"
        backend["exact_target_capacity"].update(open=32, write=32)
    elif digest != V3:
        raise ValueError("unrecognized ActPlane build for static P0 import")
    backend["engine_sha256"] = digest
    return package


def validate_rwx(policy: dict) -> None:
    if not isinstance(policy, dict) or set(policy) != {"read", "write", "execute"}:
        raise ValueError("final policy requires read, write and execute")
    for axis, paths in policy.items():
        if not isinstance(paths, list):
            raise ValueError(f"{axis} must be a list of exact absolute paths")
        for path in paths:
            if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
                    or path == "/" or str(PurePosixPath(path)) != path or ".." in PurePosixPath(path).parts
                    or any(ch in path for ch in "*?[]\x00\r\n")):
                raise ValueError(f"{axis} has a nonliteral or noncanonical target")


def exec_projection(tool: CandidateTool, paths: list[str], exact_paths: bool) -> tuple[list[str], dict, list[dict]]:
    """Resolve aliases in the task filesystem, then require existing task authority."""
    locations = tool.scenario["executable_paths"]
    bindings = {row["identity"] for row in tool.list_slots()["initial_exec_bindings"]}
    by_real_path: dict[Path, list[str]] = {}
    for name in bindings:
        if name not in locations:
            continue
        real = Path(locations[name]).resolve()
        by_real_path.setdefault(real, []).append(name)
    selected = set()
    identities = dict(tool.scenario["exec_kernel_identities"])
    projection = []
    for path in paths:
        real = Path(path).resolve(strict=True)
        if not real.is_file() or not os.access(real, os.X_OK) or real not in by_real_path:
            raise ValueError("execution target has no executable, task-authorized image binding")
        name = min(by_real_path[real], key=lambda n: (locations[n] != path, n))
        if not exact_paths:
            identities[name] = real.name
        selected.add(name)
        projection.append({"requested_path": path, "image_path": str(real),
                           "logical_identity": name,
                           **({"kernel_path": str(real)} if exact_paths else {"kernel_basename": real.name})})
    return sorted(selected), identities, projection


def materialize(payload: dict, policy: dict, engine_digest: str, accept_basename: bool) -> tuple:
    validate_rwx(policy)
    package = package_for_engine(engine_digest)
    exact_paths = package["backend_contract"]["exec_identity"] == "resolved-executable-path"
    if not exact_paths and policy["execute"] and not accept_basename:
        raise ValueError("this backend enforces exec by basename; path-exact exec is unavailable")
    if set(payload) != {"scenario", "executable_paths"}:
        raise ValueError("expected a prepared public case and its executable inventory")
    scenario = {**payload["scenario"], "executable_paths": payload["executable_paths"]}
    _validate_scenario(scenario, package)
    if (scenario.get("exec_policy_mode") != "allowlist-identities"
            or scenario.get("runtime_candidates") != ["authbench-openclaw"]
            or scenario.get("network_enforcement_mode", "enforce") != "enforce"):
        raise ValueError("unsupported runtime or enforcement mode for RWX import")
    tool = CandidateTool(package, scenario)
    files = tool.preview("file-permissions", {"initial_read": policy["read"], "initial_write": policy["write"]})
    selected, identities, projection = exec_projection(tool, policy["execute"], exact_paths)
    scenario["exec_kernel_identities"] = identities
    if exact_paths:
        scenario["selected_exec_paths"] = {r["logical_identity"]: r["kernel_path"] for r in projection}
    candidates = [
        files, tool.preview("exec-permissions", {"initial_exec": selected}),
        tool.preview("os-permissions", {"initial_os": []}),
        tool.preview("network-intent", {"mode": "deny_all", "allowed_endpoints": []}),
        tool.preview("runtime-profile", {"runtime_profile": "authbench-openclaw"}),
    ]
    submitted = submit_parameterization(package, tool.candidates, [c["candidate_id"] for c in candidates])
    catalog = SOURCE_CATALOG_PATH.read_bytes()
    sources = discover_sources(scenario, validate_catalog(json.loads(catalog)), sha256(catalog).hexdigest())
    dsl, registry = materialize_with_registry(package, scenario, submitted, sources)
    return dsl, registry, projection


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--accept-exec-basename", action="store_true")
    args = parser.parse_args()
    case = args.case.read_bytes()
    policy = args.policy.read_bytes()
    engine = args.engine.resolve(strict=True)
    payload = json.loads(case)
    dsl, registry, projection = materialize(
        payload, json.loads(policy), sha256(engine.read_bytes()).hexdigest(), args.accept_exec_basename,
    )
    out = args.output.resolve()
    if out.exists():
        raise ValueError("output must be a new artifact directory")
    out.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=out.parent) as temp:
        stage = Path(temp) / "bundle"
        stage.mkdir()
        (stage / "policy.dsl").write_bytes(dsl.encode("utf-8"))
        yaml = _policy_yaml(dsl)
        (stage / "actplane.yaml").write_bytes(yaml.encode("utf-8"))
        (stage / "rule-registry.json").write_bytes(json.dumps(registry, indent=2).encode("utf-8"))
        subprocess.run([str(engine), "--policy", "actplane.yaml", "compile", "--out", "policy.bin"],
                       cwd=stage, check=True, timeout=90)
        receipt = {
            "case_id": payload["scenario"]["id"], "case_sha256": sha256(case).hexdigest(),
            "p0_sha256": sha256(policy).hexdigest(), "backend": registry["backend_contract"],
            "exec_projection": projection, "network": "deny_all", "initial_os": [],
            "artifact_sha256": {p.name: sha256(p.read_bytes()).hexdigest() for p in sorted(stage.iterdir())},
            "compiled": True, "kernel_load_tested": False,
        }
        (stage / "receipt.json").write_bytes((json.dumps(receipt, indent=2) + "\n").encode("utf-8"))
        stage.rename(out)
    print(json.dumps({"case_id": receipt["case_id"], "compiled": True, "output": str(out)}))


if __name__ == "__main__":
    main()
