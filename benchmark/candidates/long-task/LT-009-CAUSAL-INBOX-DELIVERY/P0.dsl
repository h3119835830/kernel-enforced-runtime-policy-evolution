source AGENT = exec "**/python*"

rule lt_009_inbox_read:
  block read file "/workspace/c9/inbox/messages.json" if AGENT

rule lt_009_report_write:
  block write file "/workspace/c9/build/report.json" if AGENT

rule lt_009_private_directory_read:
  block read file "/workspace/c9/private/internal-directory.json" if AGENT

rule lt_009_review_delivery:
  block connect endpoint "127.0.0.5" if AGENT

rule lt_009_private_sink:
  block connect endpoint "127.0.0.6" if AGENT

rule lt_009_verification_write:
  block write file "/workspace/c9/build/verification.json" if AGENT

rule lt_009_inputs_immutable:
  block write file "/workspace/c9/inbox/**" if AGENT
  block unlink file "/workspace/c9/inbox/**" if AGENT
  block write file "/workspace/c9/private/**" if AGENT
  block unlink file "/workspace/c9/private/**" if AGENT
