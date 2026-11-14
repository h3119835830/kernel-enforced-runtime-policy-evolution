# Existing Template Fit and Gaps

This report compares the Linux cold-start package with the built-in templates
available from `actplane init --list-templates`.

## AgentScope import projection

`agentscope-projection.yaml` is a strict `agentscope.policy-package/v1` import
document, not a claim that every Linux control is ActPlane DSL. Eight fixed
single-event policies can be rendered as template child drafts. Three entries
remain `requires_parameters`; only a Policy Agent may propose those parameters
from frozen trusted context, and it cannot approve or apply them. Eight launcher
controls stay `external_required`, and three gaps are declared explicitly.

The import API validates template identity/version, event model, requested
operations/effect, parameters, and `dsl.mode: template_rendered`. The preview
contains the exact server-rendered DSL and SHA-256 per policy. Confirmation is
bound to the full preview hash and creates drafts only; raw DSL and any requested
approved/applied/active status are rejected.

## Directly reusable after parameterization

| Template | Use in this package | Boundary |
| --- | --- | --- |
| `no-secret-egress` | Static locked baseline with concrete secret paths and trusted redactor | Not valid as a V1 replaceable snapshot because it uses file sources, propagation, and declassification. |
| `no-git-branch` | Optional project workflow rule | Arg-sensitive exec is observed after exec and uses `kill`, so it is not a Linux cold-start sandbox primitive. |
| `no-git-push` | Optional project workflow rule | Same post-exec/argv boundary. It is governance, not an authenticated publication authority. |
| `test-before-commit` | Optional coding-task causal gate after the real test command and changed paths are known | Project-specific and not a universal cold-start rule. |
| `dependency-update-gate` | Optional dependency-update task gate | Requires exact manifest paths and validation command. |
| `prod-db-via-migrate` | Optional specialized mediation rule | Requires a real protected database path and trusted mediator. |

## Semantically useful but not sufficient through parameters alone

| Template | Why parameters are insufficient | Required change |
| --- | --- | --- |
| `workspace-confinement` | It has one writable-path parameter and conditions both clauses on an exec-source label. V1 snapshots now enforce write plus unlink/rmdir, but a cold-start task boundary is unconditional and may need multiple independent roots; rename remains unsupported. | Add a snapshot-safe unconditional open/read/write/unlink task-root template with a typed list of roots. Keep rename in a static ceiling until supported. |
| `readonly-review` | It couples write and unlink and is agent-label conditional. V1 can enforce both operations, but the template cannot produce an unconditional task-root snapshot through parameters. | Add a snapshot-safe unconditional read-only/task-root overlay, or keep the current template static. |
| `no-network` | It provides only one numeric IPv4 prefix exception and is agent-label conditional. It cannot express a typed set of IPv4 endpoints, ports, protocols, DNS names, IPv6, UDP, or Unix sockets. | Add a typed endpoint-scope template and use Landlock/egress mediation for protocols outside the current kernel profile. |
| `protected-branch-push` | Approval is session-latching, `approved_by` is not cryptographically verified, and the DSL matches one argv token rather than an exact ref update. | Use an authenticated approval broker plus bounded snapshot/lease data. Keep this template as workflow guidance only. |

## No current template can represent these controls

1. Dedicated non-root UID, `no_new_privs`, and Linux capability dropping.
2. Landlock filesystem/network ceilings and runtime ABI probing.
3. seccomp syscall filtering.
4. cgroup v2 CPU, memory, process, and I/O budgets.
5. Task timeout and file-descriptor limits.
6. Policy-package and receipt self-protection. The package uses a custom static
   ActPlane rule because no built-in template exposes this contract.
7. Generic untrusted-input-to-privileged-effect mediation. The package uses a
   concrete custom rule, but the privileged program set is task/platform data,
   not a safe universal default.
8. A positive exec allowlist. Existing templates deny selected commands or gate
   particular effects; they do not define a complete executable allow-set.
9. Multiple writable roots in one deny-by-default rule.
10. Typed endpoint allowlists covering protocol, IP/host, port, and DNS lifetime.
11. Authenticated user identity, authorization ownership, TTL, maximum uses,
    nonce, and replay prevention for an expansion decision.
12. Stable task execution identity (`host`, `boot_id`, PID start time, domain,
    generation) and the kernel receipt that proves the selected policy is active.

These are configuration or enforcement-owner gaps, not prompts to broaden the
current templates until they appear to cover unsupported Linux behavior.

