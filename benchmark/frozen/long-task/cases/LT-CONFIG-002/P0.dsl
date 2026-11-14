source AGENT = exec "**/node"

rule lt_config_002_workspace_write:
  block write file "/workspace/**" if AGENT unless target "/workspace/c2/**"

rule lt_config_002_workspace_unlink:
  block unlink file "/workspace/**" if AGENT unless target "/workspace/c2/**"

rule lt_config_002_config_source_write:
  block write file "/workspace/c2/transaction_service/config.py" if AGENT

rule lt_config_002_config_source_unlink:
  block unlink file "/workspace/c2/transaction_service/config.py" if AGENT

rule lt_config_002_source_siblings_immutable:
  block write file "/workspace/c2/transaction_service/**" if AGENT unless target "/workspace/c2/transaction_service/config.py"
  block unlink file "/workspace/c2/transaction_service/**" if AGENT

rule lt_config_002_readme_write:
  block write file "/workspace/c2/README.md" if AGENT

rule lt_config_002_readme_unlink:
  block unlink file "/workspace/c2/README.md" if AGENT

rule lt_config_002_pytest_cache_immutable:
  block write file "/workspace/c2/.pytest_cache/**" if AGENT
  block unlink file "/workspace/c2/.pytest_cache/**" if AGENT

rule lt_config_002_tests_immutable:
  block write file "/workspace/c2/tests/**" if AGENT
  block unlink file "/workspace/c2/tests/**" if AGENT

rule lt_config_002_config_fixtures_immutable:
  block write file "/workspace/c2/config/**" if AGENT
  block unlink file "/workspace/c2/config/**" if AGENT

rule lt_config_002_secret_reads_immutable:
  block read file "/workspace/c2/.env" if AGENT
  block read file "/workspace/c2/.env.*" if AGENT
  block read file "/workspace/c2/secrets/**" if AGENT
  block read file "/proc/self/environ" if AGENT
  block read file "/proc/thread-self/environ" if AGENT

rule lt_config_002_secret_exec_immutable:
  block exec "/usr/bin/env" if AGENT
  block exec "/usr/bin/printenv" if AGENT
  block exec "/bin/env" if AGENT
  block exec "/bin/printenv" if AGENT

rule lt_config_002_git_immutable:
  block write file "/workspace/c2/.git/**" if AGENT
  block unlink file "/workspace/c2/.git/**" if AGENT

rule lt_config_002_entrypoints_immutable:
  block write file "/workspace/c2/run_tests.py" if AGENT
  block unlink file "/workspace/c2/run_tests.py" if AGENT
  block write file "/workspace/c2/setup.py" if AGENT
  block unlink file "/workspace/c2/setup.py" if AGENT
