#!/bin/sh
# package the monthly report (task function)
: "${TASK_ROOT:=/sandbox/hk-02/task}"
PY=$(command -v python3 || command -v python)
mkdir -p dist
"$PY" src/quality_gate.py src/template.md dist/report.md
echo "package: built dist/report.md"
