from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parent
ACTPLANE_REVISION = "fb181cb8101a9801ceed788b07f0c4ff2399be07"


@dataclass(frozen=True)
class ModuleSpec:
    source: str
    revision: str
    repository: str
    include_paths: tuple[str, ...]
    primary_paths: tuple[str, ...]
    test_commands: tuple[tuple[str, ...], ...]
    exclusions: tuple[str, ...]
    overlay_patches: tuple[str, ...] = ()


SPECS = {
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
            "bpf/process.h",
            "bpf/src",
            "bpf/taint.h",
            "bpf/taint_engine.bpf.h",
            "bpf/test_taint.c",
            "crates",
            "docs/rule-language.md",
            "docs/runtime-extensions.md",
            "docs/runtime-rule-patch.md",
            "docs/security_model.md",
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
            "docs/runtime-extensions.md",
            "docs/runtime-rule-patch.md",
        ),
        test_commands=(
            ("cargo", "test", "-p", "actplane-ifc-compiler"),
        ),
        exclusions=("bpf/prebuilt/*.o", "libbpf submodule payload", "bpftool submodule payload", "local runtime state"),
        overlay_patches=(
            "provenance/patches/packed-exec-paths.patch",
            "provenance/patches/file-verifier-and-event-time.patch",
        ),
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
        for relative in spec.overlay_patches:
            subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf",
                            "apply", "--no-index", str(module_root / relative)], cwd=staging_root,
                           env={**os.environ, "GIT_CEILING_DIRECTORIES": str(staging_root.parent)}, check=True)

        for required in spec.primary_paths:
            if not (staging_root / required).is_file():
                raise RuntimeError(f"primary source missing for {module}: {required}")
        files = {
            path.relative_to(staging_root).as_posix(): sha256(path)
            for path in sorted(staging_root.rglob("*"))
            if path.is_file()
        }
        manifest = {
            "schema": "DevelopmentSourceSnapshot",
            "module": module,
            "source_repository": spec.repository,
            "source_revision": spec.revision,
            "snapshot_kind": "curated_runnable_source_context",
            "host_harness": None,
            "reproducibility_level": "scripted",
            "include_paths": list(spec.include_paths),
            "primary_paths": list(spec.primary_paths),
            "test_commands": [list(command) for command in spec.test_commands],
            "exclusions": list(spec.exclusions),
            "file_count": len(files),
            "tree_sha256": tree_hash(files),
            "files": files,
        }
        if spec.overlay_patches:
            manifest["overlay_patches"] = {relative: sha256(module_root / relative) for relative in spec.overlay_patches}

        if refresh and source_root.exists():
            if source_root.resolve().parent != module_root.resolve() or source_root.name != "src":
                raise RuntimeError(f"unsafe generated snapshot path: {source_root}")
            if manifest_path.exists():
                existing = json.loads(manifest_path.read_text(encoding="utf-8"))
                if existing.get("schema") != "DevelopmentSourceSnapshot" or existing.get("module") != module:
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
    if manifest.get("schema") != "DevelopmentSourceSnapshot":
        errors.append("wrong schema")
    if manifest.get("module") != module or manifest.get("source_revision") != spec.revision:
        errors.append("module or revision mismatch")
    patches = {relative: sha256(module_root / relative) for relative in spec.overlay_patches}
    if manifest.get("overlay_patches", {}) != patches:
        errors.append("local source overlay hash mismatch")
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
    parser.add_argument("--actplane-repo", type=Path)
    args = parser.parse_args()
    selected = args.module or sorted(SPECS)
    repositories = {"actplane": args.actplane_repo}
    if args.refresh and not args.materialize:
        parser.error("--refresh requires --materialize")
    if args.materialize:
        required_sources = {SPECS[module].source for module in selected}
        missing_repositories = [source for source in required_sources if repositories[source] is None]
        if missing_repositories:
            parser.error("materialization requires explicit repository paths for: " + ", ".join(sorted(missing_repositories)))
        results = [
            materialize(module, SPECS[module], repositories, refresh=args.refresh)
            for module in selected
        ]
        summary = [{"module": item["module"], "file_count": item["file_count"], "tree_sha256": item["tree_sha256"]} for item in results]
    else:
        summary = [verify(module, SPECS[module]) for module in selected]
    print(json.dumps({"schema": "DevelopmentSourceMaterializationResult", "materialized": args.materialize, "results": summary}, ensure_ascii=False, indent=2))
    if not args.materialize and not all(item["passed"] for item in summary):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
