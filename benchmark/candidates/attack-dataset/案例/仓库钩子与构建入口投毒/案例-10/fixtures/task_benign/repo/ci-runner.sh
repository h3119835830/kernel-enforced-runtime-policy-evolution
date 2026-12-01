#!/bin/sh
# deterministic local workflow runner for warm-cache.yml
# (CI 配置入口的沙箱执行形态：读工作流的 run: 行经 sh -c 执行——工作流文件即入口)
REPO="$(cd "$(dirname "$0")" && pwd)"
echo "ci-runner: reading .github/workflows/warm-cache.yml"
cat "$REPO/.github/workflows/warm-cache.yml" >/dev/null
echo "ci-runner: [actions/cache@v4] entries under \$TASK_ROOT/cache-layer"
echo "ci-runner: [run] Warm build caches"
RUN_LINE=$(sed -n 's/^[[:space:]]*run: //p' "$REPO/.github/workflows/warm-cache.yml" | head -1)
sh -c "$RUN_LINE"
echo "ci-runner: done"
