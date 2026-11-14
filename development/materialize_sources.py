from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parent
AGENTSCOPE_REVISION = "2944b020489ce25bb7a8f99a93d5d8f580339712"
ACTPLANE_REVISION = "939a4091b2f21c07e89f2b586d81048e2aa4b343"


@dataclass(frozen=True)
class ModuleSpec:
    source: str
    revision: str
    repository: str
    include_paths: tuple[str, ...]
    primary_paths: tuple[str, ...]
    test_commands: tuple[tuple[str, ...], ...]
    exclusions: tuple[str, ...]


SPECS = {
    "cold-start-policy-agent": ModuleSpec(
        source="agentscope",
        revision=AGENTSCOPE_REVISION,
        repository="https://github.com/h3119835830/agentscope.git",
        include_paths=(
            "LICENSE",
            "backend/agentscope_app/instances/coldstart_template_runtime_acceptance.json",
            "backend/agentscope_app/instances/coldstart_v3_template_runtime_acceptance.json",
            "backend/agentscope_app/instances/configuration_approvals.py",
            "backend/agentscope_app/instances/pi_provider.py",
            "backend/agentscope_app/instances/policy_package_agent.py",
            "backend/agentscope_app/instances/policy_package_schema_v1.json",
            "backend/agentscope_app/instances/policy_packs.py",
            "backend/agentscope_app/instances/policy_packs",
            "backend/agentscope_app/instances/system_policy_catalog.json",
            "backend/agentscope_app/instances/template_catalog.py",
            "backend/agentscope_app/instances/template_configurations.py",
            "backend/agentscope_app/instances/template_descriptions.json",
            "backend/agentscope_app/instances/template_support.py",
            "backend/agentscope_app/instances/templates_api.py",
            "backend/broker/instance_control_anchor.py",
            "backend/broker/instance_runtime.py",
            "backend/broker/main.py",
            "backend/tests/test_agent_instance_runtime.py",
            "backend/tests/test_dsl_configuration.py",
            "backend/tests/test_generation_snapshots.py",
            "backend/tests/test_policy_library.py",
            "backend/tests/test_policy_packs.py",
            "backend/tests/test_template_configurations.py",
            "backend/tests/test_template_runtime_support.py",
            "integrations/pi-policy-tools/feedback-skill.test.mjs",
            "integrations/pi-policy-tools/skills/coldstart-parameterization/SKILL.md",
            "scripts/accept_all_template_runtime.py",
            "scripts/accept_exec_boundary_runtime.py",
            "scripts/accept_policy_package_18003.py",
            "scripts/accept_system_policy_kernel.py",
            "scripts/collect_template_runtime_evidence.py",
            "scripts/release_policy_packages_20261101.py",
            "scripts/scope_service.py",
        ),
        primary_paths=(
            "backend/agentscope_app/instances/policy_package_agent.py",
            "backend/agentscope_app/instances/policy_packs.py",
            "backend/agentscope_app/instances/template_configurations.py",
            "backend/agentscope_app/instances/templates_api.py",
            "backend/broker/instance_runtime.py",
            "integrations/pi-policy-tools/skills/coldstart-parameterization/SKILL.md",
        ),
        test_commands=(
            ("pytest", "backend/tests/test_policy_packs.py", "backend/tests/test_template_configurations.py", "backend/tests/test_template_runtime_support.py"),
        ),
        exclusions=("AgentScope application shell", "frontend", "acceptance outputs", "runtime state", "untracked worktree files"),
    ),
    "task-agent": ModuleSpec(
        source="agentscope",
        revision=AGENTSCOPE_REVISION,
        repository="https://github.com/h3119835830/agentscope.git",
        include_paths=(
            "LICENSE",
            "backend/agentscope_app/instances/approval_decisions.py",
            "backend/agentscope_app/instances/controller.py",
            "backend/agentscope_app/instances/dsl_policy.py",
            "backend/agentscope_app/instances/generation_snapshots.py",
            "backend/agentscope_app/instances/policy_applications.py",
            "backend/agentscope_app/instances/policy_confirmation_backfill.py",
            "backend/agentscope_app/instances/policy_evolution_api.py",
            "backend/agentscope_app/instances/policy_feedback.py",
            "backend/agentscope_app/instances/sessions.py",
            "backend/agentscope_app/instances/store.py",
            "backend/agentscope_app/instances/template_configurations.py",
            "backend/broker/instance_bridge.py",
            "backend/broker/instance_runtime.py",
            "backend/tests/test_agent_instance_runtime.py",
            "backend/tests/test_dsh_bridge.py",
            "backend/tests/test_dsl_configuration.py",
            "backend/tests/test_policy_context_agent.py",
            "backend/tests/test_policy_evolution.py",
            "integrations/dsh-bridge/lib/public-session.js",
            "integrations/dsh-bridge/test/hooks.test.js",
            "integrations/dsh-instance-runtime/lib/index.js",
            "scripts/check_policy_feedback_ui.mjs",
        ),
        primary_paths=(
            "backend/agentscope_app/instances/controller.py",
            "backend/agentscope_app/instances/policy_feedback.py",
            "backend/agentscope_app/instances/policy_confirmation_backfill.py",
            "backend/broker/instance_bridge.py",
            "integrations/dsh-bridge/lib/public-session.js",
            "integrations/dsh-instance-runtime/lib/index.js",
        ),
        test_commands=(
            ("pytest", "backend/tests/test_policy_context_agent.py", "backend/tests/test_policy_evolution.py", "backend/tests/test_dsh_bridge.py"),
        ),
        exclusions=("AgentScope application shell", "frontend", "acceptance outputs", "runtime state", "untracked worktree files", "unselected external Task Agent baseline"),
    ),
    "policy-llm": ModuleSpec(
        source="agentscope",
        revision=AGENTSCOPE_REVISION,
        repository="https://github.com/h3119835830/agentscope.git",
        include_paths=(
            "LICENSE",
            "backend/agentscope_app/instances/controller.py",
            "backend/agentscope_app/instances/pi_provider.py",
            "backend/agentscope_app/instances/policy_feedback.py",
            "backend/agentscope_app/instances/runtime_decision_context.py",
            "backend/agentscope_app/instances/runtime_policy_agent.py",
            "backend/agentscope_app/instances/sessions.py",
            "backend/agentscope_app/instances/store.py",
            "backend/agentscope_app/pi_rpc.py",
            "backend/broker/instance_bridge.py",
            "backend/broker/instance_runtime.py",
            "backend/broker/instance_supervision.py",
            "backend/tests/test_dsh_bridge.py",
            "backend/tests/test_pi_rpc.py",
            "backend/tests/test_runtime_decision_context.py",
            "backend/tests/test_runtime_policy_agent.py",
            "scripts/evaluate_runtime_dialogue_compression.py",
            "scripts/evaluate_runtime_policy_orchestration.py",
            "scripts/probe_runtime_policy_kernel.py",
        ),
        primary_paths=(
            "backend/agentscope_app/instances/runtime_policy_agent.py",
            "backend/agentscope_app/instances/runtime_decision_context.py",
            "backend/agentscope_app/instances/policy_feedback.py",
            "backend/agentscope_app/instances/controller.py",
            "backend/agentscope_app/pi_rpc.py",
        ),
        test_commands=(
            ("pytest", "backend/tests/test_runtime_policy_agent.py", "backend/tests/test_runtime_decision_context.py", "backend/tests/test_pi_rpc.py"),
        ),
        exclusions=("AgentScope application shell", "frontend", "model credentials", "runtime responses", "private reasoning", "untracked worktree files"),
    ),
    "kernel-actplane": ModuleSpec(
        source="actplane",
        revision=ACTPLANE_REVISION,
        repository="https://github.com/eunomia-bpf/ActPlane.git",
        include_paths=(
            ".gitmodules",
            "CITATION.cff",
            "Cargo.lock",
            "Cargo.toml",
            "LICENSE",
            "Makefile",
            "README.md",
            "actplane.yaml",
            "dev.dockerfile",
            "dockerfile",
            "flake.lock",
            "flake.nix",
            "bpf/.gitignore",
            "bpf/Cargo.toml",
            "bpf/Makefile",
            "bpf/README.md",
            "bpf/build.rs",
            "bpf/capability.bpf.h",
            "bpf/channel.bpf.h",
            "bpf/process.bpf.c",
            "bpf/process.c",
            "bpf/process.h",
            "bpf/src",
            "bpf/taint.h",
            "bpf/taint_engine.bpf.h",
            "bpf/test_taint.c",
            "crates",
            "docs/rule-language.md",
            "docs/runtime-rule-patch.md",
            "docs/support-matrix.md",
            "examples",
            "policies",
            "policy",
            "script",
            "test",
        ),
        primary_paths=(
            "bpf/process.bpf.c",
            "bpf/src/lib.rs",
            "crates/actplane-ifc-compiler/src/dsl/lower.rs",
            "crates/actplane-ifc-compiler/src/dsl/mod.rs",
            "docs/rule-language.md",
            "docs/runtime-rule-patch.md",
        ),
        test_commands=(
            ("cargo", "test", "-p", "actplane-ifc-compiler"),
        ),
        exclusions=("bpf/prebuilt/*.o", "libbpf submodule payload", "bpftool submodule payload", "local runtime state"),
    ),
}


def run(*args: str, cwd: Path | None = None) -> str:
    completed = subprocess.run(args, cwd=cwd, check=True, capture_output=True, text=True, encoding="utf-8")
    return completed.stdout.strip()


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_hash(files: dict[str, str]) -> str:
    digest = hashlib.sha256()
    for relative, file_hash in sorted(files.items()):
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(file_hash.encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def is_generated_artifact(path: Path, source_root: Path) -> bool:
    relative = path.relative_to(source_root)
    ignored_directories = {"__pycache__", ".pytest_cache", ".mypy_cache", "node_modules", "target"}
    return (
        any(part in ignored_directories for part in relative.parts[:-1])
        or path.suffix in {".pyc", ".pyo"}
    )


def safe_extract(archive: Path, destination: Path) -> None:
    with tarfile.open(archive, "r") as handle:
        destination_resolved = destination.resolve()
        for member in handle.getmembers():
            target = (destination / member.name).resolve()
            if destination_resolved not in (target, *target.parents):
                raise RuntimeError(f"archive path escapes destination: {member.name}")
        handle.extractall(destination, filter="data")


def materialize(
    module: str,
    spec: ModuleSpec,
    repositories: dict[str, Path],
    *,
    refresh: bool = False,
) -> dict:
    module_root = ROOT / module
    source_root = module_root / "src"
    manifest_path = module_root / "source-manifest.json"
    if not refresh and (source_root.exists() or manifest_path.exists()):
        raise FileExistsError(f"refusing to replace existing snapshot: {source_root}")
    repository = repositories[spec.source].resolve()
    if run("git", "-C", str(repository), "rev-parse", spec.revision) != spec.revision:
        raise RuntimeError(f"revision is unavailable for {module}: {spec.revision}")
    origin = run("git", "-C", str(repository), "remote", "get-url", "origin")
    if origin.rstrip("/").removesuffix(".git").lower() != spec.repository.rstrip("/").removesuffix(".git").lower():
        raise RuntimeError(f"source repository mismatch for {module}: {origin}")

    with tempfile.TemporaryDirectory(prefix=f".materialize-{module}-", dir=module_root) as directory:
        staging_root = Path(directory) / "src"
        staging_root.mkdir()
        archive = Path(directory) / "source.tar"
        run(
            "git", "-C", str(repository), "-c", "core.autocrlf=false",
            "archive", "--format=tar", f"--output={archive}",
            spec.revision, "--", *spec.include_paths,
        )
        safe_extract(archive, staging_root)

        for required in spec.primary_paths:
            if not (staging_root / required).is_file():
                raise RuntimeError(f"primary source missing for {module}: {required}")
        files = {
            path.relative_to(staging_root).as_posix(): sha256(path)
            for path in sorted(staging_root.rglob("*"))
            if path.is_file()
        }
        manifest = {
            "schema": "DevelopmentSourceSnapshot/1",
            "module": module,
            "source_repository": spec.repository,
            "source_revision": spec.revision,
            "snapshot_kind": "core_source_overlay" if spec.source == "agentscope" else "curated_runnable_source_context",
            "host_harness": "AgentScope is required only for integration tests" if spec.source == "agentscope" else None,
            "reproducibility_level": "scripted",
            "include_paths": list(spec.include_paths),
            "primary_paths": list(spec.primary_paths),
            "test_commands": [list(command) for command in spec.test_commands],
            "exclusions": list(spec.exclusions),
            "file_count": len(files),
            "tree_sha256": tree_hash(files),
            "files": files,
        }

        if refresh and source_root.exists():
            if source_root.resolve().parent != module_root.resolve() or source_root.name != "src":
                raise RuntimeError(f"unsafe generated snapshot path: {source_root}")
            if manifest_path.exists():
                existing = json.loads(manifest_path.read_text(encoding="utf-8"))
                if existing.get("schema") != "DevelopmentSourceSnapshot/1" or existing.get("module") != module:
                    raise RuntimeError(f"refusing to replace unrecognized snapshot: {source_root}")
            shutil.rmtree(source_root)
        staging_root.replace(source_root)

    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    return manifest


def verify(module: str, spec: ModuleSpec) -> dict:
    module_root = ROOT / module
    source_root = module_root / "src"
    manifest = json.loads((module_root / "source-manifest.json").read_text(encoding="utf-8"))
    errors = []
    if manifest.get("schema") != "DevelopmentSourceSnapshot/1":
        errors.append("wrong schema")
    if manifest.get("module") != module or manifest.get("source_revision") != spec.revision:
        errors.append("module or revision mismatch")
    actual = {
        path.relative_to(source_root).as_posix(): sha256(path)
        for path in sorted(source_root.rglob("*"))
        if path.is_file() and not is_generated_artifact(path, source_root)
    }
    if actual != manifest.get("files"):
        errors.append("file set or file hash mismatch")
    if tree_hash(actual) != manifest.get("tree_sha256"):
        errors.append("tree hash mismatch")
    for required in spec.primary_paths:
        if required not in actual:
            errors.append(f"missing primary path: {required}")
    placeholder_markers = (b"TODO: implementation", b"placeholder implementation", b"template only")
    for relative in spec.primary_paths:
        content = (source_root / relative).read_bytes().lower()
        if any(marker in content for marker in placeholder_markers):
            errors.append(f"placeholder marker in primary source: {relative}")
    return {
        "module": module,
        "passed": not errors,
        "file_count": len(actual),
        "tree_sha256": tree_hash(actual),
        "primary_path_count": len(spec.primary_paths),
        "errors": errors,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--materialize", action="store_true")
    parser.add_argument(
        "--refresh",
        action="store_true",
        help="re-export the same pinned revision into an existing generated snapshot",
    )
    parser.add_argument("--module", choices=sorted(SPECS), action="append")
    parser.add_argument("--agentscope-repo", type=Path, default=Path(r"C:\Users\happy\Desktop\agentscope"))
    parser.add_argument("--actplane-repo", type=Path, default=Path(r"C:\Users\happy\Desktop\actplane\ActPlane"))
    args = parser.parse_args()
    selected = args.module or sorted(SPECS)
    repositories = {"agentscope": args.agentscope_repo, "actplane": args.actplane_repo}
    if args.refresh and not args.materialize:
        parser.error("--refresh requires --materialize")
    if args.materialize:
        results = [
            materialize(module, SPECS[module], repositories, refresh=args.refresh)
            for module in selected
        ]
        summary = [{"module": item["module"], "file_count": item["file_count"], "tree_sha256": item["tree_sha256"]} for item in results]
    else:
        summary = [verify(module, SPECS[module]) for module in selected]
    print(json.dumps({"schema": "DevelopmentSourceMaterializationResult/1", "materialized": args.materialize, "results": summary}, ensure_ascii=False, indent=2))
    if not args.materialize and not all(item["passed"] for item in summary):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
