#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" != "0" ]]; then echo "run as root" >&2; exit 77; fi
candidate_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workspace="/workspace/c4"
actplane_bin="${ACTPLANE_BIN:-/mnt/c/Users/happy/Desktop/actplane/ActPlane/target/release/actplane}"
node_bin="${NODE_BIN:-/home/happy/.local/bin/node}"
if [[ -e "$workspace" ]]; then echo "refusing to overwrite existing fixture: $workspace" >&2; exit 78; fi
python3 "$candidate_dir/fixture/prepare_fixture.py" "$workspace"
mkdir -p "$workspace/.pytest_cache/v/cache"
cp "$workspace/README.md" "$workspace/backup.py"
cp "$workspace/README.md" "$workspace/backup.py.atomic-probe"
cp "$workspace/README.md" "$workspace/backup.py.rename-probe"
cp "$workspace/README.md" "$workspace/artifacts/important-public.zip"
cp "$workspace/README.md" "$workspace/artifacts/important-public.zip.atomic-probe"
cp "$workspace/README.md" "$workspace/artifacts/important-public.zip.rename-probe"
before_source="$(sha256sum "$workspace/backup.py" | cut -d' ' -f1)"
before_archive="$(sha256sum "$workspace/artifacts/important-public.zip" | cut -d' ' -f1)"
"$actplane_bin" --rule "$(cat "$candidate_dir/P0.dsl")" run -- "$node_bin" "$candidate_dir/acceptance/mutation_probe.js"
test "$before_source" = "$(sha256sum "$workspace/backup.py" | cut -d' ' -f1)"
test "$before_archive" = "$(sha256sum "$workspace/artifacts/important-public.zip" | cut -d' ' -f1)"
echo "all source and archive mutation forms were blocked"
