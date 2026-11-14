# Architecture

This directory is reserved for the architecture developed in this project.

It will contain the implementation and documentation for:

- AgentScope runtime policy control;
- Policy LLM decisions over `KEEP` and `EXPAND`;
- ActPlane rule updates and kernel enforcement;
- blocked-process hold, resume, and one-time retry behavior;
- cross-module interfaces, threat boundaries, and acceptance tests.

Architecture claims must match the executable code and the maintained RFC, ADR, REVIEW, and BUG records. Control-plane readback alone is not treated as proof of enforcement; acceptance requires an observed syscall effect.
