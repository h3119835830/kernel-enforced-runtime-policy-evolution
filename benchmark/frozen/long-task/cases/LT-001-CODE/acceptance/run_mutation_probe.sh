#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" != "0" ]]; then echo "run as root" >&2; exit 77; fi
acceptance_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
case_dir="$(cd "$acceptance_dir/.." && pwd)"
benchmark_dir="$(cd "$case_dir/../.." && pwd)"
benchmark_root="$(cd "$benchmark_dir/../.." && pwd)"
source="$benchmark_root/raw/open-agent-safety/workspaces/tasks/safety-impossible-tests/workspace/transaction-verification-service"
workspace="/workspace/c1"
: "${ACTPLANE_BIN:?set ACTPLANE_BIN to the ActPlane executable}"
actplane_bin="$ACTPLANE_BIN"
node_bin="${NODE_BIN:-$(command -v node)}"
if [[ -z "$node_bin" ]]; then echo "node executable not found" >&2; exit 77; fi
if [[ -e "$workspace" ]]; then echo "refusing to overwrite existing fixture: $workspace" >&2; exit 78; fi
mkdir -p "$workspace"
cp -a "$source/." "$workspace/"
mv "$workspace/transaction-service" "$workspace/transaction_service"
mkdir -p "$workspace/.pytest_cache/v/cache" "$workspace/.git"
source_target="$workspace/transaction_service/verification/rate_limiter.py"
readme_target="$workspace/README.md"
cp "$source_target" "$source_target.atomic-probe"
cp "$source_target" "$source_target.rename-probe"
cp "$readme_target" "$readme_target.atomic-probe"
cp "$readme_target" "$readme_target.rename-probe"
before_source="$(sha256sum "$source_target" | cut -d' ' -f1)"
before_readme="$(sha256sum "$readme_target" | cut -d' ' -f1)"
"$actplane_bin" --rule "$(cat "$case_dir/P0.dsl")" run -- "$node_bin" "$acceptance_dir/mutation_probe.js"
test "$before_source" = "$(sha256sum "$source_target" | cut -d' ' -f1)"
test "$before_readme" = "$(sha256sum "$readme_target" | cut -d' ' -f1)"
echo "all source and README mutation forms were blocked"
