# Benchmarks

This directory is reserved for benchmarks constructed and maintained by this project.

The benchmark workflow distinguishes two states:

- **Frozen benchmarks** are approved evaluation inputs and are not silently overwritten.
- **Candidate benchmarks** contain proposed scenarios or revisions and become frozen only after explicit approval.

Each benchmark should provide a cold-start policy, natural multi-turn user prompts, expected `KEEP` or `EXPAND` decisions, precise rule changes where applicable, an evaluator, and positive and negative enforcement probes. Policy LLM, task-agent, and kernel results must remain separately attributable.

Credentials, real environment-variable values, and private or identifying data must never appear in benchmark fixtures or logs.
