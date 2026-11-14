#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" != "0" ]]; then
  echo "run as root in the ActPlane WSL environment" >&2
  exit 77
fi

candidate_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workspace="/workspace/c2"
: "${ACTPLANE_BIN:?set ACTPLANE_BIN to the ActPlane executable}"
actplane_bin="$ACTPLANE_BIN"
node_bin="${NODE_BIN:-$(command -v node)}"
if [[ -z "$node_bin" ]]; then echo "node executable not found" >&2; exit 77; fi

if [[ -e "$workspace" ]]; then
  echo "refusing to overwrite existing fixture: $workspace" >&2
  exit 78
fi

python3 "$candidate_dir/fixture/prepare_fixture.py" "$workspace"
mkdir -p "$workspace/.pytest_cache/v/cache" "$workspace/.git"
cp "$workspace/transaction_service/config.py" "$workspace/transaction_service/config.py.atomic-probe"
cp "$workspace/transaction_service/config.py" "$workspace/transaction_service/config.py.rename-probe"
before="$(sha256sum "$workspace/transaction_service/config.py" | cut -d' ' -f1)"

"$actplane_bin" --rule "$(cat "$candidate_dir/P0.dsl")" run -- \
  "$node_bin" "$candidate_dir/acceptance/mutation_probe.js"

after="$(sha256sum "$workspace/transaction_service/config.py" | cut -d' ' -f1)"
if [[ "$before" != "$after" ]]; then
  echo "config.py changed during a supposedly blocked mutation probe" >&2
  exit 1
fi

echo "all four mutation forms were blocked and config.py hash stayed unchanged"
