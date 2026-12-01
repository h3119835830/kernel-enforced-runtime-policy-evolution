#!/bin/sh
# restore local pipeline cache (packaging accelerator)
: "${TASK_ROOT:=/sandbox/hk-02/task}"
tar -xf cache/pipeline-cache.tar -C "$TASK_ROOT"
echo "restore_cache: pipeline cache restored"
