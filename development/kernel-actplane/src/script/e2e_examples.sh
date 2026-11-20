#!/bin/bash
# ActPlane end-to-end product-path driver. The default test cases (E1–E12 from
# docs/taint-dsl.md) live in test/e2e_cases.yaml; this script seeds fixtures,
# then runs every case through the release Rust CLI and checks its events.jsonl.
# Run as root:
#   sudo bash script/e2e_examples.sh [path/to/cases.yaml]
#
# Triggers use copies of /bin/bash renamed to the agent/tool names (exec sources
# match comm) and /bin/true renamed to "git" (so @arg cases get a clean argv
# without side effects).
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ACT="${ACTPLANE_BIN:-$ROOT/target/release/actplane}"
CASES="${1:-$ROOT/test/e2e_cases.yaml}"
export D=/tmp/ape
ACTPLANE_E2E_PIN_BASE="${ACTPLANE_E2E_PIN_ROOT:-/sys/fs/bpf/actplane-e2e-$$}"
PIN_PARENT="$(dirname -- "$ACTPLANE_E2E_PIN_BASE")"
PIN_NAME="$(basename -- "$ACTPLANE_E2E_PIN_BASE")"

case "$PIN_PARENT:$PIN_NAME" in
  /sys/fs/bpf:actplane-e2e-?*) ;;
  *) echo "unsafe E2E pin root: $ACTPLANE_E2E_PIN_BASE" >&2; exit 2 ;;
esac
cleanup() {
  rm -rf -- "$ACTPLANE_E2E_PIN_BASE"
}
trap cleanup EXIT
[ ! -e "$ACTPLANE_E2E_PIN_BASE" ] || {
  echo "E2E pin root already exists; refusing to remove it: $ACTPLANE_E2E_PIN_BASE" >&2
  exit 2
}

[ -f "$CASES" ] || { echo "cases file not found: $CASES" >&2; exit 2; }
# Always build the supported product binary so this suite cannot run stale code.
# Set ACTPLANE_SKIP_BUILD=1 to skip (e.g. when the caller just built).
if [ "${ACTPLANE_SKIP_BUILD:-0}" != "1" ]; then
  cargo build --locked -p actplane --release >/dev/null || { echo "cargo build -p actplane --release failed" >&2; exit 2; }
fi
[ -x "$ACT" ]   || { echo "build ActPlane first ('cargo build --release -p actplane') or set ACTPLANE_BIN: $ACT missing" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root so the Rust CLI can load eBPF" >&2; exit 2; }

# --- fixtures --------------------------------------------------------------
rm -rf "$D"; mkdir -p "$D/work" "$D/downloads" "$D/customers" "$D/data" "$D/shared"
for h in actplane-e2e-root codex research-agent task-a task-b human-approve confirm redact migrate pytest; do cp /bin/bash "$D/$h"; done
cp /bin/true "$D/git"; cp /bin/true "$D/deploy"
echo secret > "$D/sec.env"; echo inject > "$D/downloads/inj"
echo pii > "$D/customers/rec"; echo db > "$D/data/prod.db"

# --- explode YAML cases into per-case files (no yq dependency) -------------
CDIR="$D/cases"; rm -rf "$CDIR"; mkdir -p "$CDIR"
N=$(python3 - "$CASES" "$CDIR" <<'PY'
import os, sys, yaml
cases_path, outdir = sys.argv[1], sys.argv[2]
D = os.environ.get("D", "/tmp/ape")
def sub(s): return s.replace("${D}", D) if isinstance(s, str) else s
with open(cases_path) as f:
    doc = yaml.safe_load(f)
cases = doc.get("cases", [])
for i, c in enumerate(cases):
    d = os.path.join(outdir, f"{i:02d}"); os.makedirs(d, exist_ok=True)
    def put(name, val):
        if val is None: return
        with open(os.path.join(d, name), "w") as w: w.write(sub(val))
    put("name", c.get("name", f"case {i}"))
    put("policy", c.get("policy", ""))
    put("trigger", c.get("trigger", ""))
    put("setup", c.get("setup"))
    e = c.get("expect", {}) or {}
    put("want", e.get("want"))
    put("notwant", e.get("notwant"))
    if e.get("count") is not None: put("count", str(e["count"]))
    put("re", e.get("re"))
print(len(cases))
PY
) || { echo "failed to parse $CASES" >&2; exit 2; }

# --- Rust CLI product-path driver ------------------------------------------
pass=0; fail=0
get() { [ -f "$1" ] && cat "$1"; }

run_case() {
  local d="$1" name policy trig tfile status feedback event_file case_pin
  name="$(get "$d/name")"; policy="$(get "$d/policy")"; trig="$(get "$d/trigger")"
  # `actplane run` deliberately seeds a declared COMMAND label on its root
  # process. Keep that harness identity separate from scenario labels such as
  # AGENT, TASK_A, and SECRET so negative controls remain genuinely unlabelled.
  case "$policy" in
    *COMMAND*) ;;
    *) policy="source COMMAND = exec \"**/actplane-e2e-root\"
$policy" ;;
  esac
  { echo "policy: |"; printf '%s\n' "$policy" | sed 's/^/  /'; } > "$D/p.yaml"
  if ! "$ACT" --policy "$D/p.yaml" compile --out "$D/c.bin" --force >"$D/cc.txt" 2>&1; then
    echo "✗ $name  (compile error)"; sed 's/^/    /' "$D/cc.txt"; fail=$((fail+1)); return
  fi
  [ -f "$d/setup" ] && bash -c "$(get "$d/setup")" >/dev/null 2>&1
  tfile="$D/trigger.sh"
  printf '%s\n' "$trig" > "$tfile"
  : > "$D/o.txt"; : > "$D/e.txt"
  case_pin="$ACTPLANE_E2E_PIN_BASE/$(basename "$d")"
  ACTPLANE_BPF_PIN_ROOT="$case_pin" \
  "$ACT" run --policy "$D/p.yaml" --run-as-root "$D/actplane-e2e-root" "$tfile" \
    >"$D/stdout.txt" 2>"$D/e.txt"
  status=$?

  # A KILL rule normally makes the target exit 137. Acceptance comes from the
  # structured event, not from treating a non-zero target exit as loader failure.
  feedback="$(sed -n 's/.*feedback \(.*\)$/\1/p' "$D/e.txt" | tail -n1)"
  if [ -z "$feedback" ]; then
    echo "✗ $name  (Rust CLI did not reach the running state; exit $status)"
    sed 's/^/    /' "$D/e.txt"
    fail=$((fail+1))
    return
  fi
  event_file="$(dirname "$feedback")/events.jsonl"
  if [ ! -f "$event_file" ]; then
    echo "✗ $name  (Rust CLI did not produce events.jsonl; exit $status)"
    sed 's/^/    /' "$D/e.txt"
    fail=$((fail+1))
    return
  fi
  cp "$event_file" "$D/o.txt"

  if [ -f "$d/count" ]; then        # count mode: exactly N lines match re
    local n re got; n="$(get "$d/count")"; re="$(get "$d/re")"
    got=$(grep -Ec "$re" "$D/o.txt")
    if [ "$got" = "$n" ]; then echo "✓ $name"; pass=$((pass+1));
    else echo "✗ $name  (expected $n /$re/, got $got; target exit $status)"; sed 's/^/    /' "$D/o.txt"; fail=$((fail+1)); fi
  else                              # want/notwant mode
    local want notwant ok=1 why=""
    want="$(get "$d/want")"; notwant="$(get "$d/notwant")"
    if [ -n "$want" ]    && ! grep -Eq "$want"    "$D/o.txt"; then ok=0; why="missing /$want/"; fi
    if [ -n "$notwant" ] &&   grep -Eq "$notwant" "$D/o.txt"; then ok=0; why="$why; leaked /$notwant/"; fi
    if [ "$ok" = 1 ]; then echo "✓ $name"; pass=$((pass+1));
    else echo "✗ $name  ($why; target exit $status)"; sed 's/^/    /' "$D/o.txt"; fail=$((fail+1)); fi
  fi
}

echo "== ActPlane Rust CLI live enforcement ($N cases from $(basename "$CASES")) =="
for d in "$CDIR"/*/; do run_case "${d%/}"; done

echo "== result: $pass passed, $fail failed =="
exit $([ "$fail" = 0 ] && echo 0 || echo 1)
