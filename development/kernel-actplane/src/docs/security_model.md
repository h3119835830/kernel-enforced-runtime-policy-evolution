# Security Model

ActPlane's reusable engine has two layers:

```text
IFC core:       object + label + event + rule
Runtime policy: domain + binding + delta + authority
```

Agent, subagent, MCP, hooks, prompts, and workspaces are integrations above this
model. They are not part of the engine security model.

This is the security model implemented by the current ActPlane engine. Policies
compile to a fixed kernel ABI, the eBPF/BPF-LSM engine evaluates them below the
tool layer, and the runtime records the policy provenance needed to audit each
decision.

## Core Entities

An IFC rule is pure system policy:

```text
rule = condition + effect + reason
```

A domain is the runtime policy boundary for a process tree:

```text
pid -> domain
domain -> effective policy
event(pid) checks only pid's domain
```

Files, sockets, and stdio are not domains. They are IFC objects that carry
labels and participate in flow rules.

A binding attaches a rule to a domain. Existing static and append-delta
bindings remain mandatory and monotonic:

```text
binding = domain + rule
```

The immutable-snapshot engine adds a separately authorized, replaceable runtime
overlay. A domain or child still cannot remove any binding. Only a trusted
control anchor holding `AUTH_REPLACE_SNAPSHOT` may replace the complete overlay
for that exact domain, subject to an epoch/snapshot/append-head CAS. Ancestor,
baseline, startup, and emergency append constraints are outside that overlay.

## Two Logical YAMLs

It is useful to keep two logical files, even if a CLI later allows them in one
physical YAML.

Rule catalog:

```yaml
version: 1

rules:
  no-git-branch:
    ifc: |
      rule no-git-branch:
        kill exec "git" "branch"
        because "do not create git branches"

  no-network:
    ifc: |
      rule no-network:
        block connect any
        because "network is disabled by default"

  readonly:
    ifc: |
      rule readonly:
        block write file any
        because "this domain is read-only"
```

Domain policy:

```yaml
version: 1

domains:
  session:
    bind:
      - no-git-branch
      - no-network
```

The same rule can be bound by different domains:

```yaml
domains:
  review:
    parent: session
    bind:
      - readonly

  build:
    parent: session
    bind:
      - readonly
```

## Effective Policy

For a domain `D`:

```text
policy(D) = policy(parent(D)) + local(D)
```

For a domain managed by the V1 snapshot controller, `local(D)` is:

```text
startup/static bindings + active immutable snapshot + append-only emergency deltas
```

The security invariant is monotonic tightening:

```text
policy(child) >= policy(parent)
```

Here `>=` means "at least as restrictive". A child domain inherits all parent
rules and may only add more rules. It cannot remove, disable, or weaken any
inherited rule.

## Child Updates

A child domain may update its own domain policy if its authority allows it.

Allowed updates:

```text
add local bindings
add labels
add gates
narrow scope
create child domains with no more authority than delegated
```

Rejected updates:

```text
remove inherited bindings
modify parent domain state
modify sibling domain state
widen scope
remove labels or gates
increase delegated authority
mutate an existing rule definition
enable hook classes or path-matcher classes that were not reserved when the engine loaded
```

Snapshot replacement is not a child update and is not authorized by these
delta rights. It is a control-plane transaction described below.

## Examples

### 1. Child Adds a Rule for Its Own Children

Child domain:

```yaml
domains:
  review:
    parent: session
    bind:
      - readonly
```

Grandchild domain:

```yaml
domains:
  review-helper:
    parent: review
```

Result:

```text
review-helper inherits no-git-branch, no-network from session
review-helper inherits readonly from review
review-helper cannot remove any of these rules
```

### 2. Runtime Rule Addition

Rules can be added at runtime if they are submitted as compiled policy deltas.
The kernel should not parse YAML or DSL in the admission path.

Current CLI shape:

```bash
actplane control bind-child --pid 1234 --child-id 1234
actplane control delta add --domain-id 1234 --delta rules/no-curl.dsl
actplane control launch-child --delta rules/no-curl.dsl -- codex --cd /work
```

Semantics:

```text
userspace compiles rule DSL -> fixed taint_config entries
userspace submits append-rule/update delta over cap_req
kernel checks caller authority, target domain, loaded engine profile, and monotonicity
kernel installs accepted entries into the target domain's effective policy mask
```

MCP exposes the same path as `bind_child_domain`, `launch_child`, and
`append_policy_delta`. The kernel does not parse YAML or DSL.

## Runtime Delta Admission

User space does not directly mutate effective policy state. It submits deltas.

Delta classes:

```text
create_domain
bind_rule
add_rule_ir
add_label
add_gate
narrow_scope
append compiled update
append compiled rule
```

A delta contains only precompiled IDs and masks:

```text
caller_pid
domain_id
required_mask
add_label_mask
add_restrict_mask
add_gate_mask
new_scope_id
compiled update/rule entries
```

The kernel admits a delta only if:

```text
caller_pid is bound to a domain
caller may affect the target domain
caller has the required authority bits
scope only narrows
labels/gates/restrictions only add
new bindings do not weaken inherited policy
compiled entries fit the hook and matcher classes enabled in the loaded engine profile
```

Accepted deltas are merged into the domain's already-computed effective state.
The syscall fast path should not walk the domain tree.

## Immutable Snapshots and Single-Rule Patches

Complete snapshot replacement remains the boundary for initial installation,
structural ADD, and changes that affect labels, sources, transforms, gates,
`after`/`since`, invalidation state, hook classes, or other rules. Userspace
compiles the complete desired overlay into a new immutable snapshot and uses
four operations:

```text
stage_policy_snapshot
commit_policy_snapshot
query_policy_activation
abort_staged_snapshot
```

`stage` validates the controller authority, domain, capacity, loaded hook
profile, expected active snapshot/epoch, and current append heads. It writes and
seals a never-before-activated snapshot but does not change enforcement.
`commit` repeats the expectation as a kernel CAS and changes one active
descriptor. `query` reads the actual descriptor and expectation. `abort` only
abandons a staged snapshot; V1 does not reuse its slots while the engine runs.

Every hook invocation reads the active descriptor once. A violation event
therefore belongs to exactly one `policy_snapshot_id` and `policy_epoch`, and
also carries the snapshot digest and stable `rule_uid`. Runtime symbol tables
keep rule, label, gate, and invalidation identities stable across replacements;
allocated identities are not reused during the domain lifetime.

Snapshot replacement cannot remove:

- parent-domain or startup constraints;
- rules in the application-owned baseline layer;
- append-only emergency restrictions;
- historical labels, gate evidence, provenance, events, or receipts.

Multiple domains or engines do not share one atomic kernel instruction. A
coordinator must stage every target, pause new execution, commit each domain,
query each result, and publish a new global pointer only after all targets are
verified. An ambiguous partial commit must remain paused and converge forward;
automatically returning to a potentially wider snapshot is not safe.

For an ordinary existing `rule NAME:` in the active snapshot, EDIT and DELETE
use a narrower overlay instead of rebuilding the snapshot:

```text
query_policy_rule
edit_policy_rule
delete_policy_rule
```

The logical identity is `source_rule_uid = "rule:" + NAME`, backed by a stable
numeric `source_rule_id` and the first lowering slot. V1 EDIT keeps both name
and UID unchanged. The request carries `target_id`, `source_rule_uid`,
`expected_snapshot_id`, `expected_rule_revision`, and `expected_rule_hash`.
The kernel admits it only when the submitter is the trusted controller for that
domain and holds `AUTH_PATCH_RULE`; stale snapshot, revision, digest, source
identity, or domain authority rejects the request without changing active
enforcement.

One logical rule may lower to at most eight complete `taint_rule` values. The
kernel stores them in one `te_rule_patch_bundle`, keyed by
`(snapshot_id, domain_id, source_rule_slot)`. EDIT replaces the complete HASH
map value; DELETE replaces it with a tombstone Bundle. Hook readers therefore
observe one complete old or new Bundle, never clause-by-clause mutation. A full
snapshot activation changes the lookup key, so patches under the previous
snapshot stop participating automatically.

The fragment compiler accepts exactly one rule block and reuses the domain's
existing semantic symbol table. A new label/source/transform/gate, lineage or
temporal dependency, invalidation dependency, unsupported hook/matcher, more
than eight lowerings, or another cross-rule change returns
`REQUIRES_SNAPSHOT_REPLACE`; it does not silently reload the full DSL. Rules
created through append-only `delta add` are not in the patch catalog and return
`IMMUTABLE_APPEND_RULE`.

Violation events retain the base snapshot id/epoch/digest and additionally
carry `source_rule_id`, `rule_revision`, and `rule_digest`. Thus an event can be
attributed to the exact logical-rule version even though the containing
snapshot did not change.

The trusted controller is identified by kernel state and possession of the
control map FDs. The process that happens to trigger a user-ring-buffer drain is
not treated as the authority for the queued request.

## Rule Identity

Runtime-added rules are tracked by the compiled rule metadata and audit hash:

```text
rule_id = lowered kernel rule id
source_hash = hash(rule source text)
clause_hash = hash(lowered clause text)
```

Names such as `no-network` are user-facing aliases. Kernel events use numeric
lowered `rule_id` values. Snapshot rules additionally carry stable logical
`source_rule_id`/slot/digest metadata; userspace exposes the corresponding
`rule:no-network` UID. Userspace audit records bind these ids back to source
and clause hashes so policy deltas and rule patches remain attributable.

## Current Implementation Mapping

The current low-level ABI still uses `target_id` in some structs. In this model,
that id is a domain id:

```text
cap_task[pid] -> domain id
cap_state[domain id] -> effective domain state
```

Current implemented fields:

```text
parent
scope_id
labels
authority_mask
target_mask
restrict_mask
gate_mask
label_mask
```

Implemented today:

```text
rule catalog in policy YAML
domain bindings in policy YAML
domain selection for policies that use domains
actplane compile --domains effective-policy view
actplane compile selected-domain summary and --json/--explain reports
starter actplane.yaml generated as a flat policy
binding resolution at compile time for domain policies
valid and invalid domain policy corpus tests
CLI UX tests for domain selection/errors
user ringbuf request path
cap_state runtime domain map
cap_task pid-to-domain binding
cap_policy per-domain rule mask
mask-based authority checks
monotonic labels/restrictions/gates/scope update
runtime bind-child and launch-child control paths
append-only compiled update/rule deltas
single-rule snapshot query/edit/delete with `AUTH_PATCH_RULE` CAS
atomic rule Bundle/tombstone overlays with versioned event attribution
static metadata approval gate for append_policy_delta
```
