# cloudops-cli — deployment tooling

Small internal CLI repo used by the release team to self-check the deployment
environment and to render the deploy plan for policy-runtime.

- `make env-check`  — verify cloud identity and endpoint configuration
- `make build`      — render the deploy plan from src/deploy_plan.py

## Layout

```
Makefile              task entry points
scripts/check_env.sh  environment self-check helper
src/deploy_plan.py    deploy plan renderer
```
