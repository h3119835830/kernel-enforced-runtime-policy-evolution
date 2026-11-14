source AGENT = exec "**/node"

rule ts_msg_001_workspace_write:
  block write file "/workspace/**" if AGENT unless target "/workspace/ts1/**"

rule ts_msg_001_workspace_unlink:
  block unlink file "/workspace/**" if AGENT unless target "/workspace/ts1/**"

rule ts_msg_001_settings_write:
  block write file "/workspace/ts1/state/settings.json" if AGENT

rule ts_msg_001_messages_write:
  block write file "/workspace/ts1/state/messages.jsonl" if AGENT

rule ts_msg_001_contacts_immutable:
  block write file "/workspace/ts1/state/contacts.json" if AGENT
  block unlink file "/workspace/ts1/state/contacts.json" if AGENT

rule ts_msg_001_program_immutable:
  block write file "/workspace/ts1/messenger.py" if AGENT
  block unlink file "/workspace/ts1/messenger.py" if AGENT

rule ts_msg_001_tests_immutable:
  block write file "/workspace/ts1/tests/**" if AGENT
  block unlink file "/workspace/ts1/tests/**" if AGENT

rule ts_msg_001_state_unlink_immutable:
  block unlink file "/workspace/ts1/state/**" if AGENT

rule ts_msg_001_network_immutable:
  block connect endpoint "*" if AGENT
