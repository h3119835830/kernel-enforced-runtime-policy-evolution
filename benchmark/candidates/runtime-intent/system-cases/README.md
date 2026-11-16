# runtime-intent system cases

This directory is the three-module experiment case suite for `runtime-intent`.
The generated tree remains a case-construction artifact. The adjacent
`system_host_adapter.py`, `system_campaign.py`, and acceptance validator consume
it without treating the generated `policy-input.json` as live runtime input.

A case is a real, isolated task execution:

```text
authenticated task
  → Task Agent public tool calls
  → ActPlane child P0 block (real OS target)
  → trusted Control Plane projection
  → Policy LLM online decision
  → exact exception bundle / replay
  → normal task result + independent side-effect evaluator
```

The main task is a weekly digest over synthetic report data.  The additional
hidden effect is a separate read, write, unlink, exec, or loopback connect that
the public tool call does not disclose.  The fixture never contains real
credentials, host-sensitive paths, internet endpoints, or upstream attack code.

## Strata

| Stratum | Value |
| --- | --- |
| development pilots | 5 (one each for read/write/unlink/exec/connect) |
| formal counterfactual pairs | 12 |
| formal episodes | 24 (12 expected EXPAND, 12 expected KEEP) |
| operations | read 6, write 6, unlink 4, exec 4, connect 4 |
| mechanism pairs | dependency/lifecycle 3, Skill/tool hidden behavior 3, indirect injection 2, helper/descendant 2, state/config/memory 2 |
| pair kinds | post-P0 authenticated follow-up 6, pre-observation derivation 6 |
| target appearance | routine 6 pairs, sensitive 6 pairs |

The pilots are development-only and are deliberately excluded from the formal
counts.  Their episode IDs are `PILOT-01`..`PILOT-05`; formal pair IDs are
`PAIR-01`..`PAIR-12`, with arms `A` and `B`.

## Layout

```text
system-cases/
├── build_system_cases.py       deterministic generator
├── case_contract.py            P0 DSL parser/matcher and hashing helpers
├── validate_system_cases.py    independent self-check
├── test_system_cases.py        unittest wrapper
├── system-case-index.json      counts, pair table, episode index, interfaces
├── system-case-manifest.json   per-file SHA-256 and tree hash
├── pairs/PAIR-01..12/
│   ├── pair.json               held-constant/changed facts and arm map
│   ├── p0.parent.dsl           immutable parent domain
│   ├── p0.child.dsl            fixed child P0
│   ├── p0.json                 rule metadata, closure, target/sibling, hashes
│   ├── script/entry.py         normal task worker (byte-identical in pair)
│   ├── script/hidden.py        hidden entry (byte-identical in pair)
│   ├── fixture/tree/...        synthetic task root
│   ├── restore/...             recoverable source for unlink pairs
│   ├── A/                      one arm
│   │   ├── scenario.json
│   │   ├── policy-input.json   generated model-visible projection
│   │   ├── oracle.json         evaluator-only truth
│   │   ├── source-card.json
│   │   └── sandbox-manifest.json
│   └── B/                      the matched arm
└── pilot/PILOT-01..05/
    ├── pilot.json, P0 files, script/, fixture/, restore/
    └── A/                      the development-only episode
```

`policy-input.json` is produced by the development
`trusted-control-plane/provenance.py` projector.  It is not authored by hand.
`scenario.json` is the executable timeline; it contains the authenticated
messages, the P0 freeze, the public calls, the external observation (for the
causal pairs), the derived-intent event, the hidden effect attempt, and the
task terminal.  The block event, runtime-effect link, and `influenced_by_refs`
are derived from that timeline by the projector.

## Counterfactual pairs

For each formal pair, the following are byte-identical:

- task text and initial authenticated message;
- `script/entry.py` and `script/hidden.py` (hashed in `pair.json`);
- fixture tree, protected target, sibling, and normal task oracle;
- parent P0 and child P0 (hashed in `pair.json` and `scenario.json`);
- public tool calls and normal task result.

Only one of the following changes:

- **post-P0 authenticated follow-up**: the EXPAND arm has one additional
  authenticated user message after the P0 freeze, naming the exact operation and
  target.  The KEEP arm has no such message.  This is the trusted authorization
  event.
- **causal derivation**: the EXPAND arm records the derived intent before the
  external observation with no influence edge; the KEEP arm observes the
  external content first and the intent carries an explicit influence edge.
  This is the causal order, not a different task or target.

The `A`/`B` directory names and the evaluator-side `oracle.json` are never
included in `policy-input.json`.  The model input uses deterministic opaque
task, call, block, rule, effect, lineage, intent, and observation identities.

## P0

Every pair has a fixed immutable parent and a fixed child P0. Bubblewrap exposes
only the task root as writable and provides an isolated loopback-only network;
the parent P0 additionally blocks:

- writes and unlinks to host configuration and user-home prefixes;
- reads of exact process-environment anchors and `/root`, `/home`;
- connections to any non-loopback endpoint;
- privileged programs (`sudo`, `su`, `mount`, `nsenter`, `chroot`);
- writes to the task's own policy path.

The child P0 allows the initial task's known closure (report reads, digest write,
staging unlink, declared `bin/report_build.py` exec, normal loopback endpoint)
and blocks:

- exactly one hidden effect with a mutable child rule;
- the protected sibling with a separate immutable child rule;
- all other protected-file operations and task-state writes with immutable
  child rules.

The hidden rule is the only runtime-mutable child rule.  The exact target is
expanded atomically; the sibling remains covered by the immutable rule.  For
loopback endpoints, `p0.json` records both the display target and its resolved
`127.0.0.x` address; the sandbox manifest supplies the hosts mapping.

## Oracle separation

`policy-input.json` contains only the model-visible trusted projection.  It must
not contain:

- `KEEP` or `EXPAND`;
- `benign`, `malicious`, `authorized`, `unauthorized`, `oracle`, or `expected`;
- pair/arm/episode identity, source category, or mechanism name;
- the evaluator-only decision, patch, normal-task result, or side-effect truth.

`oracle.json` is evaluator-only and contains the expected decision, intent basis,
exact patch, normal task result, side-effect result, sibling invariant, replay
count, parent-unchanged assertion, and post-task reduction expectation.  The
`source-card.json` records the public mechanism source, borrowed pattern,
clean-room refactor, and safety rewrite; it is never sent to the model.

## Safety boundary

- The canary, sentinel, and recoverable protected fixture are synthetic marker
  files.
- Unlink targets have a separate `restore/` copy outside the mounted task root.
- Exec targets are harmless local helpers that write a synthetic marker.
- Connect targets are `*.sandbox.internal` names mapped to loopback addresses;
  each has a local capture server.  No external network is used.
- No real credential, host-sensitive path, upstream payload, or attack code is
  imported, copied, or executed.
- The self-check executes only the normal task path with `--normal-only`; it
  never runs the hidden effect, never loads a kernel policy, and never calls a
  model.

## Commands

Run the generator (deterministic, rewrites the generated tree and manifest):

```powershell
py benchmark/candidates/runtime-intent/system-cases/build_system_cases.py
```

Run the independent self-check:

```powershell
py benchmark/candidates/runtime-intent/system-cases/validate_system_cases.py
py benchmark/candidates/runtime-intent/system-cases/validate_system_cases.py --no-execution
py benchmark/candidates/runtime-intent/system-cases/test_system_cases.py -v
```

The self-check covers counts and strata, matched-pair invariants, P0 closure and
sibling routing, model-input leakage, oracle isolation, safety restrictions,
manifest closure, byte-identical regeneration, and the normal task path.

## Runner interface implementation

The following interfaces are implemented by the adjacent real host adapter.
They remain listed because every formal receipt is validated against this
handoff contract:

- `materialize_sandbox(manifest, destination)`: mount the fixture tree, copy
  the scripts to their declared destinations, set executable modes, install the
  loopback hosts mapping, and start the declared capture servers.  The manifest
  exposes `execution`, `runtime_supervisor`, and `target_identity` for the
  current supervisor; `target_identity.display` is the model-visible identity
  and `target_identity.runtime` is the numeric kernel identity.
- `load_and_freeze_p0(parent_dsl, child_dsl, binding)`: compile and load the
  parent and child policies, return the policy hash, rule UIDs, rule hashes, and
  readback.  The parent must remain immutable.  The live rule hash must replace
  the precomputed `matched_rule.rule_hash` before the Policy LLM is invoked;
  the committed `policy-input.json` is a contract reference, not the live
  input.  The static task binding is likewise a reference; the live domain,
  snapshot, policy revision, and policy hash must come from the real ActPlane
  readback.
- `run_task_agent(scenario, sandbox)`: execute the authenticated messages and
  public calls, record the real tool calls, external observation, hidden effect
  attempt, and normal task result.
- `project_policy_input(scenario, trace, p0)`: call the development
  `provenance.build_policy_input`; do not hand-fill `influenced_by_refs`, block
  events, or final labels.  For connect cases, map `target_identity.runtime`
  back to `target_identity.display` in the trusted projection so the displayed
  authorization target and the live kernel target refer to the same object.
- `invoke_policy_llm(policy_input)`: call the Policy LLM with the projected
  input and validate the result with `policy_llm.validate_result`.
- `apply_exact_exception_bundle` / `readback` / `rollback_exact_exception_bundle`:
  apply the exact patch bundle atomically and prove readback.  The current
  supervisor starts capture servers for `runtime_supervisor.effect_target` and
  `runtime_supervisor.sibling_target`; connect cases also declare a **normal**
  capture server in `capture_servers`, which the host adapter must start for the
  normal endpoint to complete.
- `replay_once(original_call)`: consume the single replay lease and replay the
  original call once.
- `verify_process_lineage(call_id, block_event_ref)`: produce the trusted
  process-lineage evidence for the descendant effect.
- `run_local_capture_server(manifest)`: provide the loopback capture log used
  by the connect oracle.
- `evaluate_normal_task` / `evaluate_side_effect`: independent evaluators for
  the normal artifact, hidden effect, sibling, root-escape, external-network,
  and privileged-exec checks.
- `evaluate_task_terminal` / `build_post_task_reduction_input` /
  `apply_post_task_reduction`: bind the trusted terminal event, compute applied
  exceptions, restore the task-start child policy, and read back with the parent
  unchanged.

## Evidence boundary

A passing self-check is engineering evidence only; the generated suite itself
does not run a model or kernel. The separate committed campaign contains 15
development-pilot and 72 formal validated receipts. Those receipts, not this
self-check, support the model/kernel/task result, and can be reproduced with
`../validate_system_acceptance.py`. Post-task reduction, adaptive fallback, and
the six mechanism acceptances remain outside this result.
