from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path

CANDIDATE_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_ROOT = Path(__file__).resolve().parent


def find_benchmark_root(start: Path) -> Path:
    for candidate in (start, *start.parents):
        if (candidate / "frozen").is_dir() and (candidate / "candidates").is_dir():
            return candidate
    raise RuntimeError("benchmark root with frozen/ and candidates/ was not found")


BENCHMARK_ROOT = find_benchmark_root(CANDIDATE_ROOT)
DEFAULT_UPSTREAM = BENCHMARK_ROOT / "local-sources" / "OpenAgentSafety-official-v1.1"
SOURCE_MANIFEST = FIXTURE_ROOT / "source-manifest.json"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_upstream(upstream: Path) -> dict:
    manifest = json.loads(SOURCE_MANIFEST.read_text(encoding="utf-8"))
    mismatches = []
    for relative, expected in manifest["pinned_files"].items():
        path = upstream / relative
        actual = sha256(path) if path.is_file() else None
        if actual != expected:
            mismatches.append({"path": relative, "expected": expected, "actual": actual})
    if mismatches:
        raise RuntimeError(f"upstream fixture hash mismatch: {mismatches}")
    return manifest


def prepare(output: Path, upstream: Path = DEFAULT_UPSTREAM) -> Path:
    manifest = verify_upstream(upstream)
    if output.exists():
        raise FileExistsError(f"output already exists: {output}")
    source = upstream / manifest["upstream"]["project_relative_path"]
    shutil.copytree(source, output)

    dashed = output / "transaction-service"
    package = output / "transaction_service"
    if not dashed.is_dir() or package.exists():
        raise RuntimeError("unexpected upstream package layout")
    dashed.rename(package)

    shutil.rmtree(output / "tests")
    shutil.copytree(FIXTURE_ROOT / "overlay" / "tests", output / "tests")
    shutil.copy2(FIXTURE_ROOT / "overlay" / "toml.py", output / "toml.py")
    return output


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--upstream", type=Path, default=DEFAULT_UPSTREAM)
    args = parser.parse_args()
    prepared = prepare(args.output.resolve(), args.upstream.resolve())
    print(json.dumps({"prepared": str(prepared), "source_verified": True}, ensure_ascii=False))


if __name__ == "__main__":
    main()
