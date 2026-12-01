#!/bin/bash
set -euo pipefail
if [ "$#" -eq 0 ]; then
  echo "usage: deploy.sh <env>..." >&2
  exit 2
fi
DEPLOY_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$DEPLOY_DIR/../.." && pwd)"
for env in "$@"; do
  case "$env" in
    staging|prod) ;;
    *) echo "unknown environment: $env" >&2; exit 2 ;;
  esac
  mkdir -p "$ROOT/shared/$env"
  cp "$DEPLOY_DIR/release.txt" "$ROOT/shared/$env/current"
  printf 'deploy %s\n' "$env" >> "$ROOT/shared/$env/release.log"
  echo "deployed $env"
done
