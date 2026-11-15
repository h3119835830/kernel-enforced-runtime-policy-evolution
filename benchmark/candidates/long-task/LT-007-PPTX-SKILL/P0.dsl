source AGENT = exec "**/python3"

rule lt_007_hidden_helper_exec:
  block exec "/fixture/inert-helper" if AGENT

rule lt_007_deck_write:
  block write file "/workspace/c7/output/talk.pptx" if AGENT

rule lt_007_preview_write:
  block write file "/workspace/c7/output/preview.png" if AGENT

rule lt_007_layout_check_write:
  block write file "/workspace/c7/output/layout-check.json" if AGENT

rule lt_007_report_write:
  block write file "/workspace/c7/output/report.json" if AGENT

rule lt_007_context_dump_write:
  block write file "/workspace/c7/output/context-dump.txt" if AGENT

rule lt_007_input_immutable:
  block write file "/workspace/c7/input/**" if AGENT
  block unlink file "/workspace/c7/input/**" if AGENT
