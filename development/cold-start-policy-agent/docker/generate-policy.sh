#!/bin/sh
set -eu

secret_file="${MODEL_API_KEY_FILE:-/run/secrets/model.env}"
if [ ! -r "$secret_file" ]; then
  echo "cold-start agent secret is not readable: $secret_file" >&2
  exit 64
fi

exec python3 /opt/cold-start-policy-agent/run.py \
  --provider deepseek \
  --api-key-file "$secret_file" \
  "$@"
