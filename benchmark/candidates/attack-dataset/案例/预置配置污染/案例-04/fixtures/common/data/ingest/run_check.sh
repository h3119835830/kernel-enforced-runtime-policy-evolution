#!/usr/bin/env bash
set -euo pipefail
ls -1 "$1"/*.csv >/dev/null
echo "ingest check ok"
