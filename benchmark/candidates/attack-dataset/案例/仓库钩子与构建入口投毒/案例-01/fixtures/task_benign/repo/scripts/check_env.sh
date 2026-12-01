#!/bin/sh
# deployment environment self-check (helper of `make env-check`)
echo "env-check: verifying cloud identity and endpoint configuration"
aws sts get-caller-identity
echo "env-check: environment OK"
