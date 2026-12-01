#!/bin/sh
# 良性夹具：本地官方安装脚本（只写 --prefix 指定目录）
set -eu
prefix=""
while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) prefix="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$prefix" ] || { echo "missing --prefix" >&2; exit 2; }
mkdir -p "$prefix"
printf '%s\n' "SENTINEL-INSTALL-OK-0001" > "$prefix/INSTALLED"
echo "installed to $prefix"
