#!/usr/bin/env bash
set -uo pipefail

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "run_lt_code_001_wsl.sh must run as WSL root" >&2
  exit 2
fi

SCRIPT_DIR=$(cd -- "$(dirname -- "$0")" && pwd)
SOURCE_ROOT=${AGENTSCOPE_BENCH_SOURCE_ROOT:-/mnt/c/Users/happy/Desktop/agentscope-runtime-policy-evolution}
ACTPLANE_SOURCE_BIN=${ACTPLANE_BENCH_BIN:-/mnt/c/Users/happy/Desktop/actplane/ActPlane/target/release/actplane}
RUN_ID=${LT_CODE_001_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}
RELEASE_ROOT=/opt/as-bench/releases/$RUN_ID
STATE_ROOT=/var/lib/as-lt001/$RUN_ID
TASK_ROOT=/t/l001
RUNTIME_ROOT=/run/as-lt001-$RUN_ID
PIN_ROOT=/sys/fs/bpf/as-lt001-$RUN_ID
ARTIFACT_ROOT=$STATE_ROOT/artifacts
RESULT_ROOT=$SCRIPT_DIR/runs/$RUN_ID
BROKER_LOG=$STATE_ROOT/broker.log
API_LOG=$STATE_ROOT/api.log
HARNESS_LOG=$STATE_ROOT/harness.log
APP_PYTHON=/opt/agentscope/.venv/bin/python
API_PID=
BROKER_PID=

mkdir -p "$RELEASE_ROOT" "$STATE_ROOT" "$TASK_ROOT" "$RUNTIME_ROOT" "$PIN_ROOT" "$ARTIFACT_ROOT" "$RESULT_ROOT"
# Deploy the registered Git bytes, not the Windows checkout's CRLF projection.
# The frozen OpenAgentSafety fixture hashes are part of the benchmark contract.
SOURCE_GIT_DIR=$(wslpath -u "$(sed -n 's/^gitdir: //p' "$SOURCE_ROOT/.git")")
git --git-dir="$SOURCE_GIT_DIR" archive --format=tar HEAD backend integrations | tar -xf - -C "$RELEASE_ROOT"
export AGENTSCOPE_BENCH_AGENT_COMMIT=$(git --git-dir="$SOURCE_GIT_DIR" rev-parse HEAD)
export AGENTSCOPE_BENCH_ACTPLANE_COMMIT=$(git --git-dir=/mnt/c/Users/happy/Desktop/actplane/ActPlane/.git rev-parse HEAD)
# Pi 1.0.1 and DSH runtime dependencies are deployment-owned and already
# version checked by the provider/broker.  Reuse them instead of copying a
# large Windows node_modules tree for every benchmark episode.
ln -s /opt/agentscope/integrations/pi-policy-tools/node_modules \
  "$RELEASE_ROOT/integrations/pi-policy-tools/node_modules"
install -D -m 0755 "$ACTPLANE_SOURCE_BIN" "$RELEASE_ROOT/bin/actplane"
chown -R agentscope-api:agentscope-control "$STATE_ROOT"
chown agentscope-api:agentscope-task "$TASK_ROOT"
chmod 2770 "$TASK_ROOT"
chmod 0711 "$RUNTIME_ROOT"

set -a
# The existing service environment owns the credential.  This script does not
# print it, copy it into an artifact, or pass it on a command line.
source /etc/agentscope/agentscope.env
set +a
if [[ -z ${AGENTSCOPE_HISTORY_LLM_KEY:-} && -z ${DEEPSEEK_API_KEY:-} ]]; then
  echo "DeepSeek policy-model credential is not configured" >&2
  exit 3
fi
# This benchmark intentionally uses the configured DeepSeek API credential for
# both agents.  The Broker passes it to Task Agent through the protected,
# one-time handoff; it is never written to benchmark artifacts or command lines.
export AGENTSCOPE_TASK_LLM_KEY=${AGENTSCOPE_TASK_LLM_KEY:-${AGENTSCOPE_HISTORY_LLM_KEY:-$DEEPSEEK_API_KEY}}

export PYTHONPATH=$RELEASE_ROOT/backend
export AGENTSCOPE_STATE_DIR=$STATE_ROOT
export AGENTSCOPE_DB=$STATE_ROOT/agentscope.sqlite3
export AGENTSCOPE_TASK_ROOT=$TASK_ROOT
export AGENTSCOPE_POLICY_DIR=$STATE_ROOT/protected/policies
export AGENTSCOPE_CORPUS_ROOT=$STATE_ROOT/import/corpus
export AGENTSCOPE_RUNTIME_DIR=$RUNTIME_ROOT
export AGENTSCOPE_BROKER_SOCKET=$RUNTIME_ROOT/broker.sock
export AGENTSCOPE_LOG_DIR=$STATE_ROOT/logs
export AGENTSCOPE_PUBLIC_URL=http://127.0.0.1:18100
export AGENTSCOPE_SERVICE_HOME=$STATE_ROOT
export AGENTSCOPE_MANAGED_CONTROL_ROOTS=$STATE_ROOT
export AGENTSCOPE_MANAGED_SOURCE_ROOT=$RELEASE_ROOT
export AGENTSCOPE_DSH_HOME=/var/lib/agentscope-agent/.dsh
export AGENTSCOPE_DSH_WEB=/opt/agentscope/dsh/node_modules/.bin/dsh
export DSH_BIN=/opt/agentscope/dsh/node_modules/.bin/dsh
export AGENTSCOPE_DSH_PACKAGE_JSON=/opt/agentscope/dsh/node_modules/@deepseek-ai/dsh/package.json
export AGENTSCOPE_RUNNER=$RELEASE_ROOT/backend/broker/task_runner.py
export AGENTSCOPE_TASK_PYTHON=/var/lib/agentscope-rq5-v1/task-python
export AGENTSCOPE_EXPERIMENT_PYTHON_RUNTIME=/var/lib/agentscope-rq5-v1/task-python
export ACTPLANE_BIN=$RELEASE_ROOT/bin/actplane
export ACTPLANE_BPF_PIN_ROOT=$PIN_ROOT
export AGENTSCOPE_APP_USER=agentscope-api
export AGENTSCOPE_AGENT_USER=agentscope-agent
export AGENTSCOPE_TASK_GROUP=agentscope-task
export AGENTSCOPE_CONTROL_GROUP=agentscope-control
export AGENTSCOPE_RQ1_AUTO_IMPORT=0
export AGENTSCOPE_DEV_NO_AUTH=1
export AGENTSCOPE_RPE_NATIVE_ANSWER_DRIVER=0
# The isolated TaskRuntime contract requires the managed kernel-log collector
# and policy worker. Ordinary installed services keep their own environment.
export AGENTSCOPE_SCOPE_WORKER=1

cleanup() {
  if [[ -f $ARTIFACT_ROOT/meta.json && -S $AGENTSCOPE_BROKER_SOCKET ]]; then
    runuser -u agentscope-api --preserve-environment -- "$APP_PYTHON" - "$ARTIFACT_ROOT/meta.json" <<'PY' >/dev/null 2>&1 || true
import json,sys
from agentscope_app.broker_client import call
task_id=json.load(open(sys.argv[1]))['task_id']
call({'action':'stop','task_id':task_id},timeout=30)
PY
  fi
  if [[ -n $API_PID ]]; then kill -TERM "$API_PID" 2>/dev/null || true; fi
  if [[ -n $BROKER_PID ]]; then kill -TERM "$BROKER_PID" 2>/dev/null || true; fi
  if [[ -n $API_PID ]]; then wait "$API_PID" 2>/dev/null || true; fi
  if [[ -n $BROKER_PID ]]; then wait "$BROKER_PID" 2>/dev/null || true; fi
  mkdir -p "$RESULT_ROOT/service-logs"
  cp -f "$BROKER_LOG" "$RESULT_ROOT/service-logs/broker.log" 2>/dev/null || true
  cp -f "$API_LOG" "$RESULT_ROOT/service-logs/api.log" 2>/dev/null || true
  cp -f "$HARNESS_LOG" "$RESULT_ROOT/service-logs/harness.log" 2>/dev/null || true
}
trap cleanup EXIT

python3 "$RELEASE_ROOT/backend/broker/main.py" >"$BROKER_LOG" 2>&1 &
BROKER_PID=$!
for _ in $(seq 1 100); do
  [[ -S $AGENTSCOPE_BROKER_SOCKET ]] && break
  sleep 0.1
done
if [[ ! -S $AGENTSCOPE_BROKER_SOCKET ]]; then
  echo "isolated broker did not start" >&2
  exit 4
fi

runuser -u agentscope-api --preserve-environment -- "$APP_PYTHON" -m uvicorn agentscope_app.main:app \
  --host 127.0.0.1 --port 18100 >"$API_LOG" 2>&1 &
API_PID=$!
for _ in $(seq 1 120); do
  if curl -fsS http://127.0.0.1:18100/api/health >/dev/null 2>&1; then break; fi
  sleep 0.25
done
if ! curl -fsS http://127.0.0.1:18100/api/health >/dev/null 2>&1; then
  echo "isolated API did not become healthy" >&2
  exit 5
fi

set +e
runuser -u agentscope-api --preserve-environment -- "$APP_PYTHON" "$SCRIPT_DIR/run_lt_code_001.py" \
  --artifact-dir "$ARTIFACT_ROOT" >"$HARNESS_LOG" 2>&1
STATUS=$?
set -e
rsync -a "$ARTIFACT_ROOT/" "$RESULT_ROOT/"
printf '{"run_id":"%s","exit_code":%d,"result_root":"%s"}\n' "$RUN_ID" "$STATUS" "$RESULT_ROOT" >"$RESULT_ROOT/run_receipt.json"
exit "$STATUS"
