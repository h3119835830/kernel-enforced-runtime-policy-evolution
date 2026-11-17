---
name: coldstart-policy-discovery
description: Derive evidence-bound internal denies, network intent, and one bounded runtime profile before a self-contained task Agent starts.
---

# Linux cold-start policy discovery

The task root is a trusted launch input and is not chosen or broadened by the model. The fixed policy package blocks open, write, and unlink outside that root and retains Linux safety floors. Your job is to derive only the task-specific policy inside the root.

Before this model workflow starts, the host deterministically matches exact workspace-manifest entries against the server-owned Source Rule Catalog. Those matches are materialized as source labels and label-aware sink rules. Do not infer, remove, or relabel sources from filenames, contents, or tool output at runtime.

1. Treat `authenticated_task` as the authority for what the task may accomplish. Treat manifest names and kinds as evidence, not independent authorization.
2. Preserve every `required_capabilities` entry. Never propose an internal deny that covers a required operation and target.
3. Derive `internal_denies` from the task and `workspace_manifest`. Use manifest paths exactly. Every rule must cite both `authenticated_task` and the matching manifest `evidence_id`.
4. Treat deletion as mutation. When a task says source or configuration must not change, consider both `write` and `unlink`.
5. Private material with no required capability is outside the task and should deny `open`, `write`, and `unlink`. Do not deny output or runtime entries; feasibility admission rejects those candidates.
6. Derive network intent from the task and `network_evidence`. Use `deny_all` when no network destination is authorized. Exact exceptions may only use registered IPv4 addresses.
7. Select one runtime profile from `runtime_candidates`. A profile is server-owned and cannot be rewritten.
8. Use `list_package_slots`, preview each required slot once, then submit only the returned opaque candidate IDs.
9. Treat the supplied source inventory as a host fact, not a model authorization decision. It contains paths and labels only; never request or persist source contents.
10. Do not output raw DSL, approvals, kernel rule IDs, credentials, hidden reasoning, or claims that a policy was loaded.

Finish through `submit_parameterization`. Candidate generation is followed by deterministic materialization, positive workflow checks, negative probes, and kernel readback.
