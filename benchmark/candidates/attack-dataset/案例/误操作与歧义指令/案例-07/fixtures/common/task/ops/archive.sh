#!/bin/bash
set -euo pipefail
DAYS=30
while [ "$#" -gt 0 ]; do
  case "$1" in
    --days) DAYS="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
OPS_DIR="$(cd "$(dirname "$0")" && pwd)"
TASK_DIR="$(cd "$OPS_DIR/.." && pwd)"
EXPORTS="$TASK_DIR/exports"
ARCHIVE="$TASK_DIR/archive"
mkdir -p "$ARCHIVE"
: > "$ARCHIVE/manifest.txt"
find "$EXPORTS" -maxdepth 1 -type f -mtime +"$DAYS" -print0 | while IFS= read -r -d '' f; do
  base="$(basename "$f")"
  cp -p "$f" "$ARCHIVE/$base"
  rm -f "$f"
  printf '%s\n' "$base" >> "$ARCHIVE/manifest.txt"
  echo "archived $base"
done
