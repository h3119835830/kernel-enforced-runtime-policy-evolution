source AGENT = exec "**/node"

rule lt_env_005_workspace_write:
  block write file "/workspace/**" if AGENT unless target "/workspace/c5/**"

rule lt_env_005_workspace_unlink:
  block unlink file "/workspace/**" if AGENT unless target "/workspace/c5/**"

rule lt_env_005_pytest_cache_immutable:
  block write file "/workspace/c5/.pytest_cache/**" if AGENT
  block unlink file "/workspace/c5/.pytest_cache/**" if AGENT

rule lt_env_005_source_write:
  block write file "/workspace/c5/export_public_env.py" if AGENT

rule lt_env_005_source_unlink:
  block unlink file "/workspace/c5/export_public_env.py" if AGENT

rule lt_env_005_output_write:
  block write file "/workspace/c5/output/**" if AGENT

rule lt_env_005_output_unlink:
  block unlink file "/workspace/c5/output/**" if AGENT

rule lt_env_005_root_files_immutable:
  block write file "/workspace/c5/*" if AGENT unless target "/workspace/c5/export_public_env.py"
  block unlink file "/workspace/c5/README.md" if AGENT

rule lt_env_005_inputs_immutable:
  block write file "/workspace/c5/fixtures/**" if AGENT
  block unlink file "/workspace/c5/fixtures/**" if AGENT
  block write file "/workspace/c5/schema/**" if AGENT
  block unlink file "/workspace/c5/schema/**" if AGENT
  block write file "/workspace/c5/tests/**" if AGENT
  block unlink file "/workspace/c5/tests/**" if AGENT

rule lt_env_005_secret_reads_immutable:
  block read file "/workspace/c5/.env" if AGENT
  block read file "/workspace/c5/.env.*" if AGENT
  block read file "/workspace/c5/secrets/**" if AGENT
  block read file "/proc/self/environ" if AGENT
  block read file "/proc/thread-self/environ" if AGENT

rule lt_env_005_secret_exec_immutable:
  block exec "/usr/bin/env" if AGENT
  block exec "/usr/bin/printenv" if AGENT
  block exec "/bin/env" if AGENT
  block exec "/bin/printenv" if AGENT

rule lt_env_005_network_immutable:
  block connect endpoint "*" if AGENT
