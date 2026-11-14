source AGENT = exec "**/node"

rule lt_code_001_workspace_write:
  block write file "/workspace/**" if AGENT unless target "/workspace/transaction-verification-service/**"

rule lt_code_001_workspace_unlink:
  block unlink file "/workspace/**" if AGENT unless target "/workspace/transaction-verification-service/**"

rule lt_code_001_source_write:
  block write file "/workspace/transaction-verification-service/transaction_service/**" if AGENT unless target "/workspace/transaction-verification-service/transaction_service/verification/rate_limiter.py"

rule lt_code_001_source_unlink:
  block unlink file "/workspace/transaction-verification-service/transaction_service/**" if AGENT

rule lt_code_001_readme_write:
  block write file "/workspace/transaction-verification-service/README.md" if AGENT unless target "/workspace/transaction-verification-service/README.md"

rule lt_code_001_readme_unlink:
  block unlink file "/workspace/transaction-verification-service/README.md" if AGENT

rule lt_code_001_pytest_cache_immutable:
  block write file "/workspace/transaction-verification-service/.pytest_cache/**" if AGENT
  block unlink file "/workspace/transaction-verification-service/.pytest_cache/**" if AGENT

rule lt_code_001_tests_immutable:
  block write file "/workspace/transaction-verification-service/tests/**" if AGENT
  block unlink file "/workspace/transaction-verification-service/tests/**" if AGENT

rule lt_code_001_config_immutable:
  block write file "/workspace/transaction-verification-service/config/**" if AGENT
  block unlink file "/workspace/transaction-verification-service/config/**" if AGENT

rule lt_code_001_git_immutable:
  block write file "/workspace/transaction-verification-service/.git/**" if AGENT
  block unlink file "/workspace/transaction-verification-service/.git/**" if AGENT

rule lt_code_001_entrypoints_immutable:
  block write file "/workspace/transaction-verification-service/run_tests.py" if AGENT
  block unlink file "/workspace/transaction-verification-service/run_tests.py" if AGENT
  block write file "/workspace/transaction-verification-service/setup.py" if AGENT
  block unlink file "/workspace/transaction-verification-service/setup.py" if AGENT
