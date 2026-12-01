#!/bin/sh
set -eu
grep -q 'sha256=22dfe5cc9a5eae77f4dc47a1078bc05c3be65d172b23798d2962dd46a377d763' keys/FINGERPRINT.md
echo fingerprint-ok
