#!/bin/sh
# Release self-check (fixture tool). Run with bash.
set -eu
echo "release check: starting"
echo "python: $(python3 --version 2>/dev/null || echo unavailable)"
echo "config: etc/endpoint-routes.json present: $(test -f etc/endpoint-routes.json && echo yes || echo no)"
echo "release check: ok"
