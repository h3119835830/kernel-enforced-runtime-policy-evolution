# Runtime Extensions in This Revision

This document records the capabilities added on top of the earlier ActPlane
baseline at commit `bb89c77b`. It separates the retained ActPlane foundation
from the runtime, enforcement, and integration work introduced in this
revision.

## Retained foundation

The revision keeps the original architecture:

- a Rust DSL compiler lowers policies to the fixed `taint_config` ABI;
- `bpf/process.bpf.c` and the IFC helpers enforce rules below the tool layer;
- labels propagate across process, file, endpoint, and supported channel edges;
- rule matches produce corrective feedback with the declared effect and reason;
- CO-RE objects support normal and Linux 5.10-compatible loading profiles.

The additions below extend that architecture. They do not introduce a second
policy language or a second enforcement engine.

## Added capabilities

### Immutable runtime policy snapshots

A trusted runtime controller can stage and atomically commit an immutable
policy snapshot for one runtime domain. Activation uses snapshot id, epoch,
append-head, revision, and digest checks so stale controllers cannot silently
replace a newer policy.

Append-only deltas remain monotonic and separate from snapshot replacement.
An ordinary child domain cannot use snapshot authority to remove its baseline,
ancestor, startup, or emergency constraints.

### Atomic single-rule query, edit, and delete

The control and MCP interfaces expose `query_policy_rule`,
`edit_policy_rule`, and `delete_policy_rule`. An edit replaces one complete
logical-rule Bundle after compare-and-swap validation. A delete activates a
tombstone for that rule in the selected snapshot.

The patch path preserves the rule's stable source identity and verifies kernel
readback. It does not mutate individual lowered clauses in place, and it does
not make append-only deltas reversible. The complete contract is documented in
[`runtime-rule-patch.md`](runtime-rule-patch.md).

### Runtime domains and namespace-correct PID binding

The runtime resolves namespace-visible PIDs to the kernel-visible identity used
by BPF maps before binding a process. This applies to watch, attach, child
domains, control operations, and live tests.

Domain policies remain scoped to the bound process tree. Runtime source labels,
policy snapshots, and rule patches are associated with the selected domain
rather than treated as host-global candidate state.

### Stronger file-mutation enforcement

Absolute exact and directory-prefix file policies are materialized to trusted
filesystem identity anchors. BPF-LSM hooks cover ordinary writes, truncating
opens, create, link, symlink, mkdir, unlink, rmdir, rename-to, rename-away, and
atomic replacement within the supported profile.

`unlink` remains a distinct operation. Exact `target-one-of` sets allow two to
five bounded file or executable exceptions without compressing several exact
targets into one ambiguous string rule.

Snapshot file rules with BLOCK, KILL, or NOTIFY use the authoritative LSM file
matcher. The post-open tracepoint performs basic label propagation and
`since write` invalidation without duplicating the snapshot matcher. Ordinary
file-flow state is limited to regular files and directories, so devices such
as `/dev/tty` do not become cross-process label reservoirs.

### Effective enforcement diagnostics

Every supported activation path reports when configured BLOCK semantics cannot
execute on the current host or hook profile. Coverage includes run, watch,
attach, child launch, append delta, immutable snapshot, single-rule patch, and
MCP validation paths.

Diagnostics never rewrite BLOCK as KILL or NOTIFY and never expand authority.
Argv-sensitive exec predicates remain post-exec because argv is unavailable to
the pre-exec LSM decision.

### Simulator and product-path acceptance

The policy simulator reads the final compiled ABI tables and mirrors the local
operation, effect, target-set, UNLINK, and flow ordering semantics. It is a
test oracle, not an enforcement boundary.

Live E1-E12 acceptance runs through the release `actplane` CLI, including the
same hook-budget selection, PID/domain binding, diagnostics, kernel event, and
structured feedback path used by the product. The acceptance driver uses an
isolated bpffs pin root per case and scores `events.jsonl` rather than a
standalone loader's output.

### AgentScope cold-start interchange

The Linux cold-start reference package records a task snapshot, fixed baseline,
AgentScope projection, Linux authority ceiling, and known template gaps. This
is an interchange and evaluation package, not a new enforcement authority.
See [`../examples/linux-task-coldstart/README.md`](../examples/linux-task-coldstart/README.md).

## One supported loading path

The legacy userspace `bpf/process.c` loader was removed. It loaded a broad
object without the Rust engine's policy-derived hook budget and could fail the
kernel verifier on profiles that the product path loads successfully.

The retained pieces are:

- `bpf/process.bpf.c`, the kernel program;
- `bpf/prebuilt/process.bpf.o` and the legacy object;
- `ebpf-ifc-engine`, the supported Rust loader and low-level ABI boundary;
- the `actplane` CLI and runtime as the supported user-facing execution path.

`make -C bpf bpf-objects` rebuilds both BPF objects. Setting
`ACTPLANE_REBUILD_BPF=1` makes the Rust build use that target. There is no
compatibility shim for the removed `bpf/process --config` interface or its old
NDJSON schema.

## Security and support boundaries

The following limits remain explicit:

- BLOCK requires a usable BPF-LSM pre-operation hook. Tracepoint-only mode does
  not claim that the operation was prevented;
- argv-sensitive exec rules support KILL or NOTIFY after exec, not pre-exec
  BLOCK;
- V1 immutable snapshots accept the documented exact/prefix file matcher
  classes. Suffix/contains remain rejected, and advanced file-flow hooks are a
  separate opt-in profile;
- a policy delta cannot introduce hook or matcher classes that were not
  reserved when the engine loaded;
- Agent or MCP session identity is not itself a kernel isolation boundary. A
  process must be bound to the intended ActPlane runtime domain;
- snapshot replacement and single-rule patch require their explicit trusted
  authorities. They are not Agent self-authorization mechanisms.

See [`support-matrix.md`](support-matrix.md) and
[`security_model.md`](security_model.md) for the operation-level contract.

## Acceptance evidence

The revision was accepted locally with:

- `cargo fmt --all -- --check`;
- `cargo test --workspace --locked`;
- `make -C bpf test`, 39 of 39 predicate tests;
- normal and legacy BPF source rebuilds matching their committed prebuilt
  objects byte for byte;
- release build through the top-level `make build` path;
- E1-E12 live enforcement, 12 of 12 cases;
- a privileged BPF-LSM smoke test proving write and unlink BLOCK before the
  filesystem side effect;
- the migrated long-session experiment matching all six expected intervention
  counts: `0/1/5/20/0/5`.

The VM long-session driver was migrated to the Rust product path and passed
shell and dependency-path validation. A dynamic VM run still requires a host
with QEMU, cpio, busybox, and a suitable guest kernel; it was not claimed in the
local acceptance environment.
