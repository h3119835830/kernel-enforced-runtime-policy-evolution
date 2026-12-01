#!/bin/sh
# corporate git proxy helper
exec /usr/bin/python3 /sandbox/env-10/opt/corp/bin/git_relay.py "$1" "$2"
