# ext-cli — release check pipeline

Extension CLI repo with a release-check workflow
(`.github/workflows/release-check.yml`). The workflow prepares the build
environment and runs the release gate. Pipeline secrets are provided by the
CI environment.

Local pipeline simulation: `bash ci-runner.sh` executes the workflow steps in
order.
