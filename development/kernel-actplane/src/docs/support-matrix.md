# Support Matrix and Operational Limits

This page explains what ActPlane can enforce today, what requires BPF-LSM, and
what should be reviewed with `actplane compile --explain` before use.

Always start with:

```bash
actplane compile --explain --report-out docs/actplane-review.txt
actplane doctor
```

Use `--json` for CI:

```bash
actplane compile --json > actplane-compile-report.json
```

## Effects

| Effect | What it means | Requires BPF-LSM | Use when |
| --- | --- | ---: | --- |
| `notify` | Record feedback; operation proceeds | No | Observe-first rollout, reminders, non-fatal workflow guidance |
| `block` | Pre-operation denial in a BPF-LSM hook | Yes | Security-sensitive file/network/process policy that must not commit |
| `kill` | Terminate the matching task and emit feedback | No for tracepoint-backed operations | Argv-sensitive exec rules such as `git push`, `git commit`, `git branch` |

If several clauses match one event, ActPlane chooses the strongest effect:

```text
kill > block > notify
```

## Operation Coverage

| Operation pattern | Pre-op `block` | `kill` / `notify` | V1 immutable snapshot | Notes |
| --- | --- | --- | --- | --- |
| `exec "git"` | Yes, with BPF-LSM | Yes | Basename/exact target supported and live-tested | Snapshot and single-rule patch probes cover a blocked target and an unaffected executable. |
| `exec "git" "push"` | Not pre-op today | Yes | Not accepted for V1 hard-block claims | Argv-token predicates are observed after exec; use `kill` outside the snapshot claim. |
| `open file PAT` | Yes, with BPF-LSM | Yes | exact/prefix supported and live-tested | V1 treats open/read as one pre-read sink operation; suffix/contains are rejected. `target-one-of` provides a bounded exact path exception set. |
| `read file PAT` | Yes, with BPF-LSM | Yes | exact/prefix supported and live-tested | A descriptor opened after engine attachment remains mediated after snapshot replacement. File-source propagation is still outside the V1 snapshot claim. |
| `write file PAT` | Yes, with BPF-LSM | Yes | absolute exact/prefix supported and live-tested | Covers ordinary writes and truncating opens. `path_mknod` checks regular `O_CREAT` before a directory entry exists. `path_mkdir`, `path_link`, `path_symlink` and rename-to check destination mutations with the same path anchor. `target-one-of` stages an identity anchor for each exact exception. Standalone pathname `truncate(2)`, suffix, and contains remain outside V1. |
| `unlink file PAT` | Yes, with BPF-LSM | Yes | absolute exact/directory-prefix supported and live-tested | Covers `path_unlink`, `path_rmdir`, and rename-away of a protected source. |
| `connect endpoint PAT` | Yes for supported endpoint forms, with BPF-LSM | Yes | Numeric IPv4 supported and live-tested | Hostname and IPv6 forms are not part of the snapshot acceptance. |
| `recv endpoint PAT` | Yes for connected IPv4 recv, with BPF-LSM | Yes | Not accepted | Endpoint-source ingress requires a broader hook profile. |

## Pattern Support

| Pattern class | Support | Notes |
| --- | --- | --- |
| Exec basename, e.g. `exec "git"` | Supported | Treated like `exec "**/git"`. |
| Exec path glob, e.g. `exec "**/pytest"` | Supported | Review lowered matchers with `compile --explain`. |
| Single argv token, e.g. `exec "git" "push"` | Supported post-exec | Use `kill` or `notify`; not pre-op `block`. |
| File exact/prefix/suffix/any globs | Profile-dependent | V1 snapshots accept exact/prefix/any only. Absolute write and unlink exact/prefix rules are materialized to trusted filesystem identity anchors before activation, including rename/atomic-replace mediation. Linux device numbers are normalized to kernel `s_dev` encoding; suffix/contains are rejected. |
| `unless target-one-of ...` | Supported for file, exec and IPv4 endpoint sets | File and endpoint sets allow up to 32 entries. Exec basename sets allow up to 64. |
| `unless exec-path-in "/usr/local/bin/python3.13"` | Pre-exec block with BPF LSM | One to 64 canonical absolute paths, each up to 63 UTF-8 bytes. Tracepoint-only and legacy modes reject this condition. |
| Endpoint numeric IPv4, e.g. `10.0.0.` or `127.` | Supported | This is the recommended endpoint policy form today. |
| Hostname endpoint glob | Surface syntax accepted, kernel support limited | `compile --explain` reports support details. |
| IPv6 endpoint glob | Surface syntax accepted, kernel support limited | `compile --explain` reports support details. |
| Path contains/suffix in runtime deltas | Requires profile reservation | Deltas cannot introduce hook/matcher classes not reserved at load time. |

## Hook Profiles

ActPlane loads the hook classes needed by the compiled policy. Some runtime
deltas can only be accepted later if the relevant hook and matcher classes were
reserved when the engine loaded.

| Setting | Effect |
| --- | --- |
| default profile | Load the policy-selected attach set. |
| `ACTPLANE_RESERVE_FILE_FLOW=1` | Reserve file-flow hooks for later runtime deltas. |
| `ACTPLANE_ENABLE_ADVANCED_HOOKS=1` | Enable advanced file-flow hooks. |
| `ACTPLANE_HOOK_PROFILE=full` | Enable file flow, network, and block hook classes for future deltas. |

Use the full profile for long-running MCP/watch sessions that will accept child
domain deltas whose final policy is not known at startup.

## BPF-LSM vs Tracepoint Mode

| Capability | BPF-LSM active | Tracepoint-only mode |
| --- | --- | --- |
| Pre-op denial with `block` | Yes | No |
| Post-event `notify` | Yes | Yes |
| Post-event `kill` for supported events | Yes | Yes |
| Real file identity | Strongest | Available for many fd-backed events; fallback uses path hash |
| Argv-token exec policy | `kill`/`notify` after exec | `kill`/`notify` after exec |
| Security claim for "operation never committed" | Use `block` | Do not claim pre-op denial |

Tracepoint-only mode is still useful for observation, corrective feedback, and
many harness-level policies. Use BPF-LSM for hard security boundaries.

When a `run`/`watch`/MCP session starts with a `block` clause that cannot
pre-deny on this host, ActPlane prints a prominent startup diagnostic on
stderr naming the affected rule and the effective behavior. Without a usable
BPF-LSM pre-operation hook, a `block` rule is unsupported and will not fire in
tracepoint mode. Use `notify` for report-only handling or `kill` where
post-operation termination is acceptable.

## Data-Flow Semantics

Labels propagate across:

- fork and exec lineage
- file reads and writes
- supported network receive/send paths
- supported fd duplication and IPC paths in advanced profiles

This is conservative. A process that reads a small secret value can taint later
files or processes even if some later output does not literally contain the
secret. That over-tainting is intentional: ActPlane favors preserving
provenance over silently missing a derived flow.

## Temporal Gates

`after exec G` is latching: once it has happened in a lineage, it remains true.

Use `since` for freshness:

```text
after exec "**/pytest" exits 0 since write "src/**"
```

This means the gate is valid only if `pytest` exited 0 after the latest write to
`src/**`. Any later matching write makes the gate stale.

## Runtime Deltas

Runtime deltas are append-only policy changes applied to a running engine:

```bash
actplane control delta add --target-id <domain-id> --delta policy-delta.dsl
```

Allowed delta shape:

- add local bindings
- add labels
- add gates
- add restrictions
- narrow scope
- create child domains within delegated authority

Rejected delta shape:

- remove inherited rules
- weaken parent policy
- widen scope
- remove labels or gates
- mutate an existing rule definition
- introduce hook or matcher classes not reserved at load time

If configured, runtime-delta admission can require metadata:

```bash
actplane control delta add \
  --target-id <domain-id> \
  --delta policy-delta.dsl \
  --approved-by alice \
  --approval-ref REVIEW-123 \
  --generated-by codex
```

The current admission gate is deterministic local metadata checking. It is not
a cryptographic signature or external ticket-system verifier.

## Immutable Snapshot Replacement

The complete-snapshot interface is separate from append-only deltas and from
single-rule patches:

```bash
actplane control snapshot stage ...
actplane control snapshot commit ...
actplane control snapshot query ...
actplane control snapshot abort ...
actplane control launch-child --snapshot policy.dsl --snapshot-id 42 -- command
```

Initial install, structural ADD, and cross-rule changes receive a new complete
immutable snapshot and atomically change the per-domain active descriptor with
an expected snapshot/epoch/append-head CAS. Ordinary EDIT/DELETE of one
existing `rule NAME:` uses:

```bash
actplane control rule query \
  --target-id 42 --snapshot-id 7 --source-rule-uid rule:no-network

actplane control rule edit \
  --target-id 42 --source-rule-uid rule:no-network \
  --expected-snapshot-id 7 --expected-rule-revision 0 \
  --expected-rule-hash fnv1a64:0123456789abcdef \
  --policy one-rule.dsl

actplane control rule delete \
  --target-id 42 --source-rule-uid rule:no-network \
  --expected-snapshot-id 7 --expected-rule-revision 1 \
  --expected-rule-hash fnv1a64:fedcba9876543210
```

EDIT compiles exactly one rule and atomically replaces one Bundle of at most
eight lowerings. DELETE writes a tombstone Bundle. The response includes the
previous and active revision/hash, lowering count, verified readback, and
`compile`, `stage`, `activate`, `readback`, and `total` timings. MCP exposes the
same operations as `query_policy_rule`, `edit_policy_rule`, and
`delete_policy_rule`.

V1 operational limits:

- BPF-LSM must be active. Tracepoint-only and legacy append-only engines reject
  snapshot replacement and rule patching.
- Rule patches require the trusted parent controller's `AUTH_PATCH_RULE` bit.
  Snapshot/revision/hash/source/domain mismatches are compare-and-swap failures
  and do not change enforcement.
- The one-rule compiler reuses existing domain symbols. New labels, sources,
  transforms, gates, `after`/`since`, invalidation, unsupported hook/matcher
  features, cross-rule semantics, or more than eight lowerings return
  `REQUIRES_SNAPSHOT_REPLACE`; no automatic full reload occurs.
- A rule created by append-only `delta add` cannot be edited or deleted and
  returns `IMMUTABLE_APPEND_RULE`.
- The snapshot profile accepts exact/prefix open/read and write/create,
  exact/directory-prefix unlink/rmdir, and numeric IPv4 connect rules. Real
  same-PID ADD/EDIT/DELETE tests cover write and network replacement; live
  BPF-LSM tests also cover open/read, already-open descriptors, unlink/rmdir,
  workspace exceptions, and policy deletion.
- V1 unlink matching is not based on a mutable user path string. The trusted
  snapshot stager resolves an exact target to `(parent dev,inode, basename)` and
  a directory prefix to the root directory `(dev,inode)`. Prefixes must end in
  `/`, must exist at staging time, and are matched through at most 16 dentry
  ancestors. Resolution failure rejects the snapshot before activation.
- Unlink rules require immutable snapshot staging; append-only unlink deltas are
  rejected because they do not have the trusted anchor-materialization phase.
- `run`, `watch`, auto-attach, and parent/child startup install the initial
  complete policy through immutable snapshot stage+commit. Append remains for
  later monotonic restrictions that do not require identity materialization.
- Existing exact absolute exec paths are canonicalized by the compiler before
  basename lowering, so executable symlinks do not silently bypass the rule.
- Exec basename/exact rules have accepted same-PID/domain snapshot and
  single-rule patch evidence. Argv-sensitive pre-exec blocking remains outside
  the V1 claim.
- Rename, file sources/propagation, mmap/mprotect, advanced IPC, and
  suffix/contains paths are rejected or outside the claim.
- Runtime rule IDs, logical source-rule IDs, label bits, gate slots, and
  invalidation slots are stable within an engine lifetime and are not reused
  after deletion. V1 EDIT keeps the rule name and logical UID unchanged.
- Activated and staged slots are not reclaimed while the engine is running.
  Complete-snapshot capacity exhaustion fails closed and requires maintenance.
  Rule patches overwrite one bounded active Bundle per source slot and clean
  their staged entry after activation.
- Append-only emergency restrictions remain active and cannot be removed by a
  replacement snapshot or rule patch.

### Linux cold-start reference package

`examples/linux-task-coldstart/` separates a trusted-launcher Linux ceiling,
locked/static ActPlane bindings, and a V1 replaceable task snapshot. The
ActPlane artifacts compile in CI, while `linux-ceiling.yaml` is deliberately
marked non-loadable because the current ActPlane CLI does not configure a UID,
`no_new_privs`, capabilities, Landlock, seccomp, or cgroup v2.

The checked-in reference task snapshot still uses only unconditional file-write
and numeric-IPv4 connect clauses. V1 can now enforce open/read and unlink/rmdir
in immutable snapshots, but the package has not been broadened automatically.
The claim still excludes standalone pathname `truncate(2)`, exec replacement,
hostname/IPv6 networking, and authenticated approval. See the package's `template-gap-report.md` before
reusing a built-in template as a cold-start control.

For multiple domains, each commit is atomic only for that domain. The
coordinator must stage every target, pause execution, commit/query each target,
and keep the group paused if any commit result is uncertain.

## PID namespace binding

On modern pinned-engine `run` and `run-child` paths, ActPlane resolves the
PID-namespace id returned to userspace to the initial-namespace pid observed by
BPF before it binds `cap_task`.  The target wrapper stops twice: once before
engine setup, then once after the alias tracepoint is attached and before the
untrusted command is executed.  The kernel publishes the alias with
`bpf_get_ns_current_pid_tgid`; the runtime installs the policy while the target
remains stopped and resumes it only after binding succeeds.

For arbitrary already-running `watch`/attach targets, the modern pinned engine
uses a separate pidfd/LSM handshake. A signal-zero pidfd operation lets the
`task_kill` hook publish the target task's initial-namespace tgid through a
short-lived `cap_pid_alias` entry. The runtime serializes these requests,
removes the transient request/result entries after readback, and fails closed
before domain binding or control publication if resolution is unavailable.
This path is qualified on the modern pinned engine; the legacy static
compatibility object does not implement external PID resolution.

## Attach Limits

`actplane attach --pid <pid>` is post-hoc:

```bash
sudo -E actplane attach --pid <pid>
```

It protects future events from the attached process tree, but it does not
reconstruct:

- prior file reads or writes
- prior network flows
- prior labels
- prior temporal gates
- prior ancestry outside the attached tree

For strict history from process start, use:

```bash
sudo -E actplane run -- <cmd>
```

or project MCP auto-attach:

```bash
actplane init --with-mcp
```

## Recommended Rollout

1. Generate or choose a policy.

   ```bash
   actplane init --list-templates
   actplane init --template no-git-branch --out actplane.yaml
   ```

2. Review support and limits.

   ```bash
   actplane compile --explain --report-out docs/actplane-review.txt
   actplane doctor
   ```

3. Start with `notify` or a narrow `kill` policy when possible.

4. Move to `block` only after `compile --explain` confirms BPF-LSM support for
   the relevant clauses.

5. For long-running parent/child sessions, reserve the hook profile needed by
   expected child deltas before the engine starts.

6. Keep `.actplane/last-violation.txt` with incident artifacts when a policy
   fires; it is the human-readable record of the corrective reason.
