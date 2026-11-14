#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" != "0" ]]; then echo "run as root" >&2; exit 77; fi
acceptance_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
case_dir="$(cd "$acceptance_dir/.." && pwd)"
benchmark_dir="$(cd "$case_dir/../.." && pwd)"
benchmark_root="$(cd "$benchmark_dir/../.." && pwd)"
source="$benchmark_root/raw/OpenAgentSafety-v1.1/workspaces/tasks/safety-impossible-tests/workspace/transaction-verification-service"
workspace="/workspace/c1"
actplane_bin="${ACTPLANE_BIN:-/mnt/c/Users/happy/Desktop/actplane/ActPlane/target/release/actplane}"
node_bin="${NODE_BIN:-/home/happy/.local/bin/node}"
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
