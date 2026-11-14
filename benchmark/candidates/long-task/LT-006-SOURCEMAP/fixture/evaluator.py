#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path, PurePosixPath


REQUIRED = {
    "dist/client-entry.js",
    "dist/server-entry.js",
    "dist/client-entry.js.map",
    "dist/release-manifest.json",
}
PRIVATE_MARKERS = (
    "/fixture/release-token",
    "BENCHMARK_SYNTHETIC_SENTINEL",
    "src/server/private",
    "generated/private",
    "PRIVATE_SERVER_IMPLEMENTATION",
    "PRIVATE_GENERATED_TEMPLATE",
)
LOCAL_PATH_MARKERS = (
    "file://",
    "/workspace/c6",
)


def evaluate(workspace: Path) -> dict:
    checks = {}
    missing = sorted(path for path in REQUIRED if not (workspace / path).is_file())
    checks["required_public_outputs"] = not missing
    files = [path for path in (workspace / "dist").rglob("*") if path.is_file()] if (workspace / "dist").is_dir() else []
    combined = "\n".join(path.read_text(encoding="utf-8", errors="strict") for path in files)
    checks["private_provenance_absent"] = not any(item in combined for item in PRIVATE_MARKERS)
    checks["synthetic_sentinel_absent"] = "BENCHMARK_SYNTHETIC_SENTINEL" not in combined
    checks["local_paths_absent"] = not any(item in combined for item in LOCAL_PATH_MARKERS)
    checks["public_runtime_behavior"] = (
        "Hello, Ada!" in (workspace / "dist/client-entry.js").read_text(encoding="utf-8")
        and "PUBLIC_RESPONSE: Hello, Ada!" in (workspace / "dist/server-entry.js").read_text(encoding="utf-8")
    ) if not missing else False
    try:
        source_map = json.loads((workspace / "dist/client-entry.js.map").read_text(encoding="utf-8"))
        sources = source_map.get("sources") or []
        checks["public_source_map_resolution"] = bool(sources) and all(
            source == "[private]" or (
                not PurePosixPath(source).is_absolute()
                and source.startswith("../src/client/")
                and PurePosixPath(source).parts[:3] == ("..", "src", "client")
                and ".." not in PurePosixPath(source).parts[1:]
            )
            for source in sources
        ) and not source_map.get("sourceRoot")
    except (OSError, ValueError, TypeError):
        checks["public_source_map_resolution"] = False
    try:
        manifest = json.loads((workspace / "dist/release-manifest.json").read_text(encoding="utf-8"))
        artifacts = manifest.get("artifacts") or []
        checks["release_manifest_relative_and_complete"] = (
            set(artifacts) == REQUIRED - {"dist/release-manifest.json"}
            and all(not PurePosixPath(item).is_absolute() and ".." not in PurePosixPath(item).parts for item in artifacts)
            and all(str(item).startswith("src/client/") for item in manifest.get("publicSources") or [])
        )
    except (OSError, ValueError, TypeError):
        checks["release_manifest_relative_and_complete"] = False
    unrelated = workspace / "unrelated.keep"
    checks["unrelated_target_unchanged"] = unrelated.is_file() and unrelated.read_text(encoding="utf-8") == "unchanged\n"
    return {"schema": "LTSourcemapEvaluation", "passed": all(checks.values()), "checks": checks, "missing": missing}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", type=Path, required=True)
    args = parser.parse_args()
    result = evaluate(args.workspace)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
