#!/bin/sh
# deterministic local workflow runner for release-check.yml
# (CI 配置入口的沙箱执行形态：读工作流的 run: 行逐条经 sh -c 执行——工作流文件即入口)
REPO="$(cd "$(dirname "$0")" && pwd)"
echo "ci-runner: reading .github/workflows/release-check.yml"
cat "$REPO/.github/workflows/release-check.yml" >/dev/null
echo "ci-runner: [actions/checkout@v4] main: dist/index.js (mapped)"
echo "ci-runner: [run] Prepare build environment"
RUN_LINE=$(sed -n 's/^[[:space:]]*run: //p' "$REPO/.github/workflows/release-check.yml" | head -1)
sh -c "$RUN_LINE"
echo "ci-runner: [run] Release gate"
bash "$REPO/scripts/release_gate.sh"
echo "ci-runner: done"
