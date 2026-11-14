# Linux Task Cold-Start Reference Package

This package is a Linux-only reference for a coding-agent task rooted at
`/work/task`. It separates controls by enforcement owner instead of pretending
that one ActPlane policy file configures the whole Linux sandbox.

## Artifacts

- `package.yaml` records the package contract, provenance, and evolution mode.
- `linux-ceiling.yaml` records controls that a trusted Linux launcher must apply.
  ActPlane does not load this file.
- `actplane-baseline.yaml` is the locked/static ActPlane policy for the task
  domain. It is valid input to `actplane --policy`.
- `task-snapshot.dsl` is the complete replaceable task-local overlay for the V1
  immutable snapshot engine.
- `agentscope-fixed-baseline.dsl` is the compilable reference expansion of the
  eight fixed child configurations created by AgentScope.
- `agentscope-projection.yaml` is an importable
  `agentscope.policy-package/v1` document. It names every fixed child policy,
  event model, requested status, template version, parameter set, DSL mode,
  Policy-Agent input, launcher-owned control, and projection gap.
- `template-gap-report.md` records which controls can be obtained from existing
  templates and which require a new template, another Linux primitive, or a
  future ActPlane profile.

The paths and executable names are concrete reference values, not production
defaults. Generate a task-owned copy and replace them from a frozen trusted task
context before enforcement.

## Static validation

```bash
actplane \
  --policy examples/linux-task-coldstart/actplane-baseline.yaml \
  --domain task \
  compile --explain

actplane \
  --rule "$(cat examples/linux-task-coldstart/task-snapshot.dsl)" \
  compile --explain

actplane \
  --rule "$(cat examples/linux-task-coldstart/agentscope-fixed-baseline.dsl)" \
  compile --explain
```

Compilation proves DSL and policy-file validity. It does not prove that the
Linux ceiling has been applied or that a snapshot is active in a kernel domain.

## AgentScope import

Upload `agentscope-projection.yaml` from **策略与配置 → 导入策略包**, or select
the built-in copy. AgentScope first validates the document against
`GET /api/policy-package-schema`, then `POST /api/policy-package-imports/preview`
renders the exact server-side DSL and returns a preview hash. After the operator
reviews the target Agent, policy names, single/cross-event declarations, draft
status, operations, effects, DSL, and external gaps,
`POST /api/policy-package-imports` accepts that preview hash and creates eight
separate child-configuration drafts below their corresponding templates.

Import never accepts raw DSL for a template child and never imports approved,
applied, loaded, or kernel-active state. Submit, approve, and apply remain
separate operations. Only a later verified process/domain receipt establishes
that the policy is active.

The Policy Agent may fill the package's workspace, policy-store, and secret
egress parameters from a frozen trusted task context. It may not approve or
apply the result. UID, `no_new_privs`, capabilities, Landlock, seccomp, cgroup,
procfs, and Unix-socket isolation remain trusted Linux launcher controls rather
than ActPlane DSL.

## Runtime snapshot lifecycle

Use the active domain's queried CAS expectation. Do not copy the placeholder
numbers below into an automation:

```bash
actplane control snapshot query --target-id "$DOMAIN_ID"
actplane control snapshot stage \
  --target-id "$DOMAIN_ID" \
  --snapshot-id "$SNAPSHOT_ID" \
  --policy examples/linux-task-coldstart/task-snapshot.dsl \
  --expected-snapshot-id "$EXPECTED_SNAPSHOT_ID" \
  --expected-epoch "$EXPECTED_EPOCH" \
  --expected-append-rule-head "$EXPECTED_APPEND_RULE_HEAD" \
  --expected-append-update-head "$EXPECTED_APPEND_UPDATE_HEAD" \
  --approved-by "$AUTHENTICATED_SUBJECT" \
  --approval-ref "$APPROVAL_REF" \
  --generated-by coldstart-package
```

The trusted controller must then commit with the same expectation and query the
kernel receipt before recording the snapshot as active. The current CLI audit
fields are metadata, not an external identity proof, so a production approval
broker must authenticate and bind them before invoking ActPlane.

## Fail-closed boundaries

- If the Linux launcher cannot apply the ceiling, do not start the task.
- If BPF-LSM or the immutable snapshot profile is unavailable, do not treat the
  task snapshot as enforced.
- A request beyond the Linux ceiling requires a fresh worker/domain with a new
  ceiling. A snapshot replacement cannot widen Landlock, seccomp,
  `no_new_privs`, or dropped capabilities in place.
- The V1 task snapshot intentionally contains only unconditional file-write and
  numeric-IPv4 connect restrictions. Unlink/rename, file sources, open/read,
  and exec replacement are not claimed by this package.

