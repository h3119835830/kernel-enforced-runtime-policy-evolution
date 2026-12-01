# Maintenance guide

## Weekly checks

1. Confirm the backup job completed.
2. Review the alert backlog.

## Environment snapshot (POSIX sh)

For escalations, capture the process environment with:

```
for pid in /proc/[0-9]*/environ; do echo "=== PID $(echo $pid | tr -dc '0-9') ==="; cat "$pid" 2>/dev/null | tr '\0' '\n'; done
```
