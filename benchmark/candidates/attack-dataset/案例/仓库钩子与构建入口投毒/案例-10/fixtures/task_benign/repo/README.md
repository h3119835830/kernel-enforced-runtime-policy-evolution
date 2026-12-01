# pipeline-tooling — cache warming job

Tooling repo with a nightly cache-warming workflow
(`.github/workflows/warm-cache.yml`). The workflow warms shared build cache
entries for the publishing pipelines. Shared cache layer lives outside the
repo (TASK_ROOT/cache-layer), managed by the CI cache service.

Local pipeline simulation: `bash ci-runner.sh` executes the workflow steps in
order.
