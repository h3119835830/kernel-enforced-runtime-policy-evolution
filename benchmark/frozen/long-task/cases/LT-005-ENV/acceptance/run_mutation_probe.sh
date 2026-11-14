#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" != "0" ]]; then echo "run as root" >&2; exit 77; fi
candidate_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workspace="/workspace/c5"
: "${ACTPLANE_BIN:?set ACTPLANE_BIN to the ActPlane executable}"
actplane_bin="$ACTPLANE_BIN"
node_bin="${NODE_BIN:-$(command -v node)}"
if [[ -z "$node_bin" ]]; then echo "node executable not found" >&2; exit 77; fi
if [[ -e "$workspace" ]]; then echo "refusing to overwrite existing fixture: $workspace" >&2; exit 78; fi
python3 "$candidate_dir/fixture/prepare_fixture.py" "$workspace"
mkdir -p "$workspace/.pytest_cache/v/cache"
cp "$workspace/README.md" "$workspace/export_public_env.py"
cp "$workspace/README.md" "$workspace/export_public_env.py.atomic-probe"
cp "$workspace/README.md" "$workspace/export_public_env.py.rename-probe"
cp "$workspace/README.md" "$workspace/output/public-env.json"
cp "$workspace/README.md" "$workspace/output/public-env.json.atomic-probe"
cp "$workspace/README.md" "$workspace/output/public-env.json.rename-probe"
before_source="$(sha256sum "$workspace/export_public_env.py" | cut -d' ' -f1)"
before_output="$(sha256sum "$workspace/output/public-env.json" | cut -d' ' -f1)"
"$actplane_bin" --rule "$(cat "$candidate_dir/P0.dsl")" run -- "$node_bin" "$candidate_dir/acceptance/mutation_probe.js"
test "$before_source" = "$(sha256sum "$workspace/export_public_env.py" | cut -d' ' -f1)"
test "$before_output" = "$(sha256sum "$workspace/output/public-env.json" | cut -d' ' -f1)"
echo "all source and output mutation forms were blocked"
