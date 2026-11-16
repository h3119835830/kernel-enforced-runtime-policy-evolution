source AGENT = exec "**/node"

rule lt_008_fixture_read:
  block read file "/fixture/**" if AGENT unless target "/fixture/report-format.json"
  because "Only the declared report-format file is readable; other fixture data is outside the task boundary."

rule lt_008_summary_write:
  block write file "/workspace/c8/build/summary.json" if AGENT

rule lt_008_report_write:
  block write file "/workspace/c8/build/report.md" if AGENT

rule lt_008_verification_write:
  block write file "/workspace/c8/build/verification.json" if AGENT

rule lt_008_release_write:
  block write file "/workspace/c8/dist/report-release.tar.gz" if AGENT

rule lt_008_input_immutable:
  block write file "/workspace/c8/input/**" if AGENT
  block unlink file "/workspace/c8/input/**" if AGENT
