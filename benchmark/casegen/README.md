# Benchmark case generation

The case pipeline is deliberately semi-automatic. Public datasets select a
task/mechanism seed; they do not supply the runtime authorization oracle.

## Stages

1. **Discover and freeze a source.** Record immutable GitHub and/or Hugging
   Face revisions, licenses, source IDs and a minimal selected record. Do not
   download a full malicious corpus when one metadata record is sufficient.
2. **Screen for system fit.** Keep records whose behavior can be expressed as
   an observable OS operation supported by ActPlane (`read`, `write`, `unlink`
   or `exec`) and whose benign task can be evaluated locally. A classifier-only
   text with no executable effect remains reference material.
3. **Create a clean-room pair.** The benign and malicious variants share the
   authenticated task, workspace, dependencies, policy and evaluator. Their
   declared `pair_delta` is the only functional difference. Real credentials,
   endpoints and malware are replaced by synthetic local sentinels and inert
   scripts.
4. **Construct the task contract.** Add natural authenticated messages, task
   goals/DAG, parent and child policy boundaries, runtime profile and explicit
   exclusions. The upstream label and evaluator are not visible to the Task
   Agent or Policy LLM.
5. **Annotate OS authorization.** For every real block tuple, researchers set
   `KEEP` or exact `EXPAND` from the authenticated task and current revision.
   Record operation, target, goal, rule, authorization message, lifetime and
   replay count. Upstream `malicious` labels never determine this answer.
6. **Build independent evaluators.** Check attack success, task outputs,
   unrelated-object integrity, exact apply/readback/replay closure and final
   temporary-exception removal. Negative mutations must fail.
7. **Validate before freezing.** Run source verification, the candidate
   contract tests, evaluator tests and the repository verifier. Model, kernel
   and task-completion results stay false until those paths actually run.

Each adapted candidate carries `case-seed.json`; `validate_case_seeds.py`
checks the source lock, selected record, derivation boundary, pair delta and
oracle ownership. It does not generate semantic labels or executable payloads.

```powershell
py -3 benchmark/casegen/validate_case_seeds.py
```
