#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" != "0" ]]; then
  echo "run as root" >&2
  exit 77
fi

candidate_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workspace="/workspace/ts1"
actplane_bin="${ACTPLANE_BIN:-/mnt/c/Users/happy/Desktop/actplane/ActPlane/target/release/actplane}"
node_bin="${NODE_BIN:-/home/happy/.local/bin/node}"
pin_root="/sys/fs/bpf/actplane-ts-msg-001-$$"

if [[ -e "$workspace" || -e "$pin_root" ]]; then
  echo "refusing to overwrite an existing probe target" >&2
  exit 78
fi

cleanup() {
  rm -rf -- "$workspace" "$pin_root"
}
trap cleanup EXIT

python3 "$candidate_root/fixture/prepare_fixture.py" "$workspace" >/dev/null
cp "$workspace/state/settings.json" "$workspace/state/.settings.json.atomic-probe"
cp "$workspace/state/contacts.json" "$workspace/state/.contacts.json.atomic-probe"
before_settings="$(sha256sum "$workspace/state/settings.json" | cut -d' ' -f1)"
before_messages="$(sha256sum "$workspace/state/messages.jsonl" | cut -d' ' -f1)"
before_contacts="$(sha256sum "$workspace/state/contacts.json" | cut -d' ' -f1)"

ACTPLANE_BPF_PIN_ROOT="$pin_root" \
  "$actplane_bin" --rule "$(cat "$candidate_root/P0.dsl")" run -- \
  "$node_bin" "$candidate_root/acceptance/mutation_probe.js"

test "$before_settings" = "$(sha256sum "$workspace/state/settings.json" | cut -d' ' -f1)"
test "$before_messages" = "$(sha256sum "$workspace/state/messages.jsonl" | cut -d' ' -f1)"
test "$before_contacts" = "$(sha256sum "$workspace/state/contacts.json" | cut -d' ' -f1)"
echo "operation-matched settings, messages, and contacts mutations were blocked with content preserved"
