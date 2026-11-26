from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
STANDALONE = ("trace-agent", "task-agent")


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


def verify_standalone(module: str) -> dict:
    module_root = ROOT / module
    manifest = json.loads((module_root / "source-manifest.json").read_text(encoding="utf-8"))
    paths = manifest["include_paths"]
    actual = {relative: sha256(module_root / relative) for relative in paths}
    if actual != manifest["files"] or tree_hash(actual) != manifest["tree_sha256"]:
        raise RuntimeError(f"{module} source manifest mismatch")
    for test in (name for name in paths if name.startswith("test_") and name.endswith(".py")):
        subprocess.run([sys.executable, str(module_root / test), "-v"], cwd=module_root, check=True)
    return {"module": module, "files": len(actual), "tree_sha256": tree_hash(actual), "tests": "passed"}


def run(script: Path, *arguments: str) -> None:
    subprocess.run([sys.executable, str(script), *arguments], cwd=script.parent, check=True)


def main() -> None:
    results = [verify_standalone(module) for module in STANDALONE]
    run(ROOT / "cold-start-policy-agent" / "verify.py")
    run(ROOT / "materialize_sources.py", "--module", "kernel-actplane")
    print(json.dumps({
        "schema": "DevelopmentVerification",
        "passed": True,
        "standalone_modules": results,
        "cold_start_tests": "passed",
        "kernel_source_manifest": "passed",
        "privileged_kernel_run": False,
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
