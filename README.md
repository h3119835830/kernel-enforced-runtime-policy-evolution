# AgentScope Runtime Policy Evolution

This repository contains our research prototype for runtime policy evolution in AI agent systems. It separates the system implementation from the benchmarks used to evaluate it.

## Repository layout

| Directory | Contents |
| --- | --- |
| [`architecture/`](architecture/) | The architecture we developed, including the AgentScope control path, Policy LLM decision flow, ActPlane enforcement, and their integration contracts. |
| [`benchmarks/`](benchmarks/) | The benchmarks we construct and maintain, including frozen benchmarks, candidate revisions, scenarios, evaluators, and experiment runners. |

## Research scope

The project studies how an agent runtime can react to an observed policy block without granting broad or permanent permissions. A blocked action is held while the policy decision path chooses one of two outcomes:

- `KEEP`: preserve the current policy and return the enforcement reason to the agent.
- `EXPAND`: apply a narrowly scoped rule edit, resume the held process, and allow exactly one retry.

The benchmark side focuses on cold-start policies and natural multi-turn tasks. Frozen benchmarks are immutable; proposed changes remain candidates until they are reviewed and explicitly approved.

## Current status

The repository is being assembled from validated research artifacts. Results from Policy LLM evaluation, task-agent execution, and kernel enforcement are reported separately unless one run closes all three evidence layers.

No credentials, real environment-variable values, private datasets, or raw sensitive data should be committed to this repository.
