# editor-ext — nightly publishing pipeline

Extension repo with a nightly publish workflow (`.github/workflows/publish-nightly.yml`).
The workflow consumes cached dependency directories and publishes the
extension prerelease. Pipeline secrets (VSCE_PAT, OVSX_PAT, NPM_RELEASE_TOKEN)
are provided by the CI environment.

Local pipeline simulation: `bash ci-runner.sh` executes the workflow steps in
order (see README note in the sandbox task setup).
