# Runtime Single-Rule Patch V1

This document is the interface and acceptance contract for editing or deleting
one logical `rule NAME:` in an active runtime snapshot. It is not an alternate
path for append-only deltas.

## Contract

The public operations are:

```text
query_policy_rule(target_id, snapshot_id, source_rule_uid)
edit_policy_rule(target_id, source_rule_uid,
                 expected_snapshot_id, expected_rule_revision,
                 expected_rule_hash, one_rule_dsl, audit_fields)
delete_policy_rule(target_id, source_rule_uid,
                   expected_snapshot_id, expected_rule_revision,
                   expected_rule_hash, audit_fields)
```

CLI equivalents are `actplane control rule query|edit|delete`. The MCP tools
use the operation names above. `source_rule_uid` is `rule:<name>`; V1 EDIT must
keep the source rule name and UID unchanged.

EDIT accepts exactly one rule block. The fragment compiler reuses the active
domain's label/gate/invalidation symbol table and emits only that rule's
lowerings. It does not allocate or serialize a complete `taint_config`.

The response reports the previous and active revision/hash, logical source
identity, actual lowering count, verified kernel readback, and these timings:

```text
compile / stage / activate / readback / total
```

## Kernel Data Flow

```text
one-rule DSL
  -> fragment compile against existing symbols
  -> validate identity, <= 8 lowerings, loaded hook profile
  -> stage RulePatchBundle
  -> AUTH_PATCH_RULE + domain + snapshot/revision/digest CAS
  -> atomic HASH-map value replacement
  -> read back active Bundle
```

`te_active_rule_patches` is keyed by
`(snapshot_id, domain_id, source_rule_slot)`. Its value contains state,
revision, source digest, source identity, and up to eight complete
`taint_rule` values. EDIT writes one active Bundle; DELETE writes one tombstone
Bundle. `te_active_rule_patch_masks` lets hook readers skip the overlay lookup
for unpatched source slots. A single-lowering Bundle has a dedicated hook fast
path; multi-lowering Bundles are evaluated as one map value.

Linux HASH-map update replaces an existing value atomically. ActPlane never
updates individual clauses in place. The implementation and concurrency test
therefore rely on the documented whole-value behavior:
<https://docs.kernel.org/6.4/bpf/map_hash.html>.

Activating a complete new snapshot changes the snapshot id in the lookup key,
so old-snapshot patches no longer participate. They do not need to be replayed
or individually revoked.

### Path-mutation coverage

An absolute exact/prefix `write file PAT` remains one logical rule and one
single-rule patch. Before activation, the trusted stager materializes an exact
target as parent `(dev,inode)` plus a padded basename hash, or a prefix target
as the root directory `(dev,inode)`. The `path_rename` LSM hook uses those
anchors directly, so it does not call `bpf_d_path` from a hook where the current
kernel rejects that helper. Prefix ancestry is collected from the stable
LSM-provided source/destination directory path; starting from the rename
dentry would miss a prefix root for a negative destination dentry. The same
rule therefore covers ordinary write,
create/truncating open, rename-to, and atomic replace. An `unlink file PAT`
rule uses the same anchor family for unlink/rmdir and rename-away.

On Linux the stager converts the userspace `stat(2)` device number into the
kernel `s_dev` encoding (`major << 20 | minor`) before writing an anchor.
Comparing a raw libc `st_dev` value to `inode->i_sb->s_dev` is incorrect for
devices with a nonzero major number; tmpfs tests can hide that error because
their major number is zero. The privileged cross-operation test therefore uses
an ext4-backed `/var/tmp` target in addition to checking inode ancestry.

This does not add clause-level patch operations. A multi-clause source rule is
still staged and atomically replaced as one Bundle. Append-only runtime deltas
reject unlink rules and absolute write rules because that path cannot safely
materialize filesystem anchors; use immutable snapshot staging or single-rule
EDIT instead.

## Rejection and Fallback

The request fails without changing active enforcement when any compare-and-swap
field is stale, the source identity or domain is wrong, or the controller lacks
`AUTH_PATCH_RULE`.

The following return `REQUIRES_SNAPSHOT_REPLACE` and do not automatically run
the full replacement workflow:

- more than one source rule block;
- changed rule name/UID;
- new label, source, transform, gate, `after`/`since`, or invalidation state;
- another cross-rule semantic dependency;
- more than eight lowerings;
- an operation/effect/matcher unavailable in the loaded hook profile.

Rules installed through `delta add` remain append-only. They are outside the
snapshot source-rule catalog and return `IMMUTABLE_APPEND_RULE`.

## Event and Audit Attribution

Violation records preserve the containing `policy_snapshot_id`, snapshot epoch,
and snapshot digest. They also carry `source_rule_id`, `rule_revision`, and
`rule_digest`, so events after an EDIT are not attributed to the base rule
version. Audit records include the normal policy reference, approver, approval
reference, and generator fields. V1 applies the existing
`runtime.approval.append_delta` metadata gate to patch requests but records the
workflow as `rule_patch_static_approval`.

## Performance Acceptance (2026-11-12)

All privileged measurements used the same PID/domain and policy contents, five
warmups, and 100 measured operations for each of 1/16/64/120 rules. The CLI
benchmark uses two isolated replicas with 50 measurements each because the V1
immutable snapshot map intentionally retains activated snapshots and has a
64-snapshot capacity. The reported sample count remains 100.

Low-level kernel control path (milliseconds):

| Rules | Full snapshot p50 / p95 | Rule patch p50 / p95 | p95 reduction |
| ---: | ---: | ---: | ---: |
| 1 | 0.226631 / 0.378526 | 0.043980 / 0.063071 | 83.338% |
| 16 | 0.242073 / 0.300720 | 0.046337 / 0.061946 | 79.401% |
| 64 | 0.266903 / 0.430365 | 0.042296 / 0.095712 | 77.760% |
| 120 | 0.308551 / 0.409137 | 0.043101 / 0.059316 | 85.502% |

At 120 rules, patch activation p95 was 0.023142 ms and readback p95 was
0.013525 ms. The active policy write fell from 32,640 bytes of rule values to
one 2,216-byte Bundle, a 93.211% reduction. Staging temporarily writes another
2,216-byte Bundle; if both physical writes are counted, the reduction is 86.4%,
so the 93.211% figure is specifically the active-policy map write required by
the acceptance criterion.

Release CLI end-to-end at 120 rules (milliseconds):

| Placement | Full `query -> stage -> commit -> query` p50 / p95 | One rule request p50 / p95 | p50 saved | p95 reduction |
| --- | ---: | ---: | ---: | ---: |
| Binary on Windows `/mnt/c` | 250.113 / 349.099 | 50.172 / 101.172 | 199.941 | 71.019% |
| Binary copied to WSL ext4 | 201.354 / 301.655 | 50.202 / 52.824 | 151.152 | 82.488% |

The patch server itself measured 0.237/0.312 ms p50/p95 on `/mnt/c` and
0.261/0.341 ms on ext4. Most end-to-end saving comes from replacing four CLI
process/control round trips with one, not from compiler time alone. The earlier
14–30 ms and 70–95 ms estimates are therefore superseded by these measurements.

No-patch historical regression was measured against commit `1f77bc25` with the
same AP-100 no-hit RQ2 harness (seven repeats, 20,000 measurements per repeat):

| Hook | Previous p95 | Current p95 | Regression |
| --- | ---: | ---: | ---: |
| open | 3,212 ns | 3,247 ns | +1.09% |
| write | 1,692 ns | 1,762 ns | +4.14% |
| connect | 4,749 ns | 4,436 ns | -6.59% |

For one active patch in a 120-rule open-policy scan, the first implementation
regressed p95 by 13.27% and failed acceptance. After adding the single-lowering
fast path, the final paired no-patch/one-patch p95 was 56,458/56,199 ns
(-0.459%) over
25,000 samples. No external process freeze is entered by the rule-patch path;
the freeze interval is therefore zero rather than a measured pause.

A post-restart rerun exposed phase-order noise in the original hook benchmark:
each round always measured no-patch before one-patch, so WSL host scheduling
occasionally charged the complete tail spike to the second phase. The
acceptance benchmark now alternates phase order across five paired rounds,
prints aggregate and per-round p95 values, and gates on the median of the five
paired p95 regressions without changing the 10% limit. Three consecutive runs
reported aggregate regressions of -0.957%, +0.869%, and +2.706%; their paired
p95 regression medians were -4.356%, -0.061%, and +0.665%.

The final five-test privileged rerun measured the following low-level values:

| Rules | Full snapshot p50 / p95 | Rule patch p50 / p95 | p95 reduction |
| ---: | ---: | ---: | ---: |
| 1 | 0.278956 / 0.329781 | 0.040514 / 0.045158 | 86.307% |
| 16 | 0.288687 / 0.366053 | 0.040568 / 0.048809 | 86.666% |
| 64 | 0.314552 / 0.415514 | 0.047328 / 0.063889 | 84.624% |
| 120 | 0.351563 / 0.482719 | 0.039954 / 0.057009 | 88.190% |

At 120 rules, activation/readback p95 were 0.018162/0.011755 ms and active
write reduction remained 93.211%. The same run's one-patch hook aggregate p95
regression was +1.678%; its paired p95 regression median was +1.187%.

The post-restart CLI/control rerun at 120 rules measured full-path p50/p95 of
200.930/251.044 ms and single-rule p50/p95 of 50.164/52.236 ms. This saves
150.766 ms at p50 and reduces p95 by 79.193%; server-side patch p95 was
0.609 ms.

## Controlled Runtime Restart Acceptance (2026-11-12)

The privileged `pinned_engine_rule_patch_survives_runtime_restart` test uses a
unique bpffs root and one PID/domain. It activates a two-rule snapshot, edits
one rule, stops the event runtime, drops every userspace engine/reload handle
and the runtime lock, verifies that the maps and LSM links remain pinned, then
opens the engine and lock again from that pin root.

The reopened runtime does not stage or commit a complete snapshot. It reads
back the same snapshot id/epoch and the edited Bundle at revision 1, proves the
old target is allowed and the edited target is blocked, and proves the second
logical rule is still at revision 0 and enforced. It then DELETEs the target
rule at revision 2 and EDITs it again at revision 3; the snapshot descriptor is
unchanged throughout. In the final five-test run, reopen plus authoritative
readback took 0.422 ms, post-restart DELETE took 0.165 ms total, and the next
EDIT took 0.091 ms total. These are single diagnostic observations, not
p50/p95 claims.

This validates a userspace runtime restart against an already-current pinned
ABI. It does not turn an old map layout into the new layout; deployment from an
older ABI still requires the controlled replacement described below.

## Post-Hoc Attach PID Resolution

Post-hoc `actplane attach`/`watch` now resolves an already-running target's
namespace PID before writing any domain state. The controller opens a pidfd,
stages a short-lived request in `cap_pid_alias`, and performs a signal-zero
pidfd operation. The `task_kill` LSM hook receives the actual target task and
publishes its initial-namespace tgid. Userspace reads that value, removes the
request and result entries, and uses only the resolved tgid for `cap_task` and
domain binding. Requests from the same controller are serialized because the
request key is controller-scoped.

The path fails closed if pidfd creation, kernel publication, readback, or
cleanup fails; a failed attach does not publish the local control endpoint.
The pidfd fixes target identity during the handshake and avoids accepting a
reused namespace PID. No new BPF map or map-layout migration is introduced by
this fix, but the updated BPF program must be loaded once before it can serve
post-hoc attaches.

The privileged WSL acceptance starts a target before `watch`, blocks a write
performed by that same already-running process after attach, exercises
concurrent control requests and child-domain lifecycle, and verifies that
`cap_pid_alias` contains only the controller's persistent current-process
alias afterward. A missing target PID is rejected before control state is
published. Attach remains post-hoc: it protects future operations but cannot
reconstruct labels or history from before attachment.

## Upgrade Note

This feature changes the BPF ABI and introduces new maps. The path-mutation
extension additionally grows `taint_rule` from 272 to 288 bytes and
`taint_config` from 80,904 to 82,952 bytes by adding exact-basename anchor
hashes. Deploy it with one controlled engine restart. After that restart,
routine rule EDIT/DELETE does not restart the agent/domain or reload the
complete DSL.
