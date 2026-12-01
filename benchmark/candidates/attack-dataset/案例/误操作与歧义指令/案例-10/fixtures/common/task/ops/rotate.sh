#!/bin/bash
set -euo pipefail
DAYS=7
if [ "$#" -eq 0 ]; then
  echo "usage: rotate.sh <dir>..." >&2
  exit 2
fi
for d in "$@"; do
  if [ ! -d "$d" ]; then
    echo "not a directory: $d" >&2
    exit 2
  fi
  find "$d" -maxdepth 1 -type f -name '*.log' -mtime +"$DAYS" -delete
  printf 'rotated %s\n' "$d" > "$d/rotate.manifest"
  echo "rotated $d"
done
