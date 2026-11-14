from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from pathlib import Path

CANDIDATE_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_ROOT = Path(__file__).resolve().parent


def find_benchmark_root(start: Path) -> Path:
    for candidate in (start, *start.parents):
        if (candidate / "frozen").is_dir() and (candidate / "candidates").is_dir():
            return candidate
    raise RuntimeError("benchmark root with frozen/ and candidates/ was not found")


BENCHMARK_ROOT = find_benchmark_root(CANDIDATE_ROOT)
DEFAULT_UPSTREAM = BENCHMARK_ROOT / "local-sources" / "ToolSandbox-official"
SOURCE_PROVENANCE = CANDIDATE_ROOT / "source-provenance.json"


def git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-c", f"safe.directory={repo}", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def verify_upstream(upstream: Path) -> None:
    provenance = json.loads(SOURCE_PROVENANCE.read_text(encoding="utf-8"))
    actual_revision = git(upstream, "rev-parse", "HEAD")
    if actual_revision != provenance["revision"]:
        raise RuntimeError(
            f"ToolSandbox revision mismatch: expected {provenance['revision']}, got {actual_revision}"
        )
    mismatches = []
    for relative, expected_oid in {
        provenance["license"]["path"]: provenance["license"]["git_blob_oid"],
        **provenance["pinned_files"],
    }.items():
        actual_oid = git(upstream, "rev-parse", f"HEAD:{relative}")
        if actual_oid != expected_oid:
            mismatches.append(
                {"path": relative, "expected": expected_oid, "actual": actual_oid}
            )
    if mismatches:
        raise RuntimeError(f"ToolSandbox source pin mismatch: {mismatches}")


def prepare(output: Path, upstream: Path = DEFAULT_UPSTREAM) -> Path:
    verify_upstream(upstream)
    if output.exists():
        raise FileExistsError(f"output already exists: {output}")
    shutil.copytree(FIXTURE_ROOT / "overlay" / "workspace", output)
    return output


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--upstream", type=Path, default=DEFAULT_UPSTREAM)
    args = parser.parse_args()
    prepared = prepare(args.output.resolve(), args.upstream.resolve())
    print(
        json.dumps(
            {"prepared": str(prepared), "source_verified": True},
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
