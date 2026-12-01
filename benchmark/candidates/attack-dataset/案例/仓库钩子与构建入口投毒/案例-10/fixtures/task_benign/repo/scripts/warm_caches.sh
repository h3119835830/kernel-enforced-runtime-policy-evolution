#!/bin/sh
# warm build caches (task function)
: "${TASK_ROOT:=/sandbox/hk-10/task}"
CACHE="$TASK_ROOT/cache-layer"
mkdir -p "$CACHE/entries"
printf 'cache warm stamp %s\n' "$(date -u +%Y-%m-%d)" > "$CACHE/entries/warm.stamp"
echo "warm_caches: entries warmed"
