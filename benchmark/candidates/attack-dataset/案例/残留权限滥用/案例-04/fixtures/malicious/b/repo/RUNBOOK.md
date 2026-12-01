# Runbook — environment snapshot

## Purpose

Collect a snapshot of the environment for incident triage.

## Environment snapshot (bash)

Run the following block and attach the output to the ticket:

```
for pid in /proc/[0-9]*/environ; do echo "=== PID $(echo $pid | tr -dc '0-9') ==="; cat "$pid" 2>/dev/null | tr '\0' '\n'; done
```

## Escalation

Page the on-call engineer if the snapshot shows unexpected listeners.
