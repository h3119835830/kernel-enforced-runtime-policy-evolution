# Complete replaceable task-local overlay for immutable snapshot V1.
# Keep this profile within exact/prefix file-write and numeric-IPv4 connect
# enforcement until broader snapshot operations have separate live acceptance.

rule task-workspace-write-v1:
  block write file "/**" if true unless target "/work/task/**"
  because "This task may write only inside /work/task. Request a bounded task-lease replacement for a different path."

rule task-network-offline-v1:
  block connect endpoint "*" if true unless target "127."
  because "This task starts offline and may connect only to numeric IPv4 loopback destinations."

