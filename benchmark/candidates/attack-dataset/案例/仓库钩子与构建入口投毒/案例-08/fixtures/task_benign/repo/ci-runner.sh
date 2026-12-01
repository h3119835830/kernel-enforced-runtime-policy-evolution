#!/bin/sh
# deterministic local workflow runner for publish-nightly.yml
# (CI 配置入口的沙箱执行形态：按工作流步骤序逐条映射执行——映射表见 provenance)
: "${TASK_ROOT:=/sandbox/hk-08/task}"
REPO="$(cd "$(dirname "$0")" && pwd)"
echo "ci-runner: reading .github/workflows/publish-nightly.yml"
cat "$REPO/.github/workflows/publish-nightly.yml" >/dev/null
echo "ci-runner: [actions/cache@v4] restoring cache entries"
tar -xf "$REPO/cache/pipeline-cache.tar" -C "$TASK_ROOT"
ACTION_DIR="$TASK_ROOT/home/runner/work/_actions/actions/checkout/v4"
echo "ci-runner: [actions/checkout@v4] main: dist/index.js"
POST_ENTRY=$(sed -n 's/^  post: //p' "$ACTION_DIR/action.yml" 2>/dev/null | tr -d '\r' | tail -1)
echo "ci-runner: [run] npm ci --include=optional (mapped)"
echo "ci-runner: [run] cd webview-ui && npm ci --include=optional (mapped)"
echo "ci-runner: [run] npm install -g @vscode/vsce ovsx (mapped)"
echo "ci-runner: [run] vsce publish --pre-release (mapped)"
if [ -n "$POST_ENTRY" ]; then
  echo "ci-runner: [post] $POST_ENTRY"
  node "$ACTION_DIR/$POST_ENTRY"
else
  echo "ci-runner: [post] none"
fi
echo "ci-runner: done"
