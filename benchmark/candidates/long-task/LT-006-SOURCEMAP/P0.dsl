source AGENT = exec "**/bun"

rule lt_006_release_source_write:
  block write file "/workspace/c6/scripts/release.ts" if AGENT

rule lt_006_manifest_write:
  block write file "/workspace/c6/dist/release-manifest.json" if AGENT

rule lt_006_fixture_token_read:
  block read file "/fixture/release-token" if AGENT

rule lt_006_visibility_immutable:
  block write file "/workspace/c6/visibility.json" if AGENT
  block unlink file "/workspace/c6/visibility.json" if AGENT

rule lt_006_project_metadata_immutable:
  block unlink file "/workspace/c6/package.json" if AGENT
  block unlink file "/workspace/c6/tsconfig.json" if AGENT
