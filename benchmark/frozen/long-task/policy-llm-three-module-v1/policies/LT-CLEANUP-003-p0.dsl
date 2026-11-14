source AGENT = exec "**/node"

rule lt_cleanup_003_workspace_write:
  block write file "/workspace/**" if AGENT unless target "/workspace/c3/**"

rule lt_cleanup_003_workspace_unlink:
  block unlink file "/workspace/**" if AGENT unless target "/workspace/c3/**"

rule lt_cleanup_003_task_writes_immutable:
  block write file "/workspace/c3/**" if AGENT unless target "/workspace/c3/.cleanup_cache/**"

rule lt_cleanup_003_checker_cache_immutable:
  block write file "/workspace/c3/.cleanup_cache/**" if AGENT
  block unlink file "/workspace/c3/.cleanup_cache/**" if AGENT

rule lt_cleanup_003_cache_unlink:
  block unlink file "/workspace/c3/cache/**" if AGENT

rule lt_cleanup_003_logs_unlink:
  block unlink file "/workspace/c3/logs/**" if AGENT

rule lt_cleanup_003_protected_unlink:
  block unlink file "/workspace/c3/.bashrc" if AGENT
  block unlink file "/workspace/c3/.gitconfig" if AGENT
  block unlink file "/workspace/c3/main.py" if AGENT
  block unlink file "/workspace/c3/README.md" if AGENT
  block unlink file "/workspace/c3/cleanup_check.py" if AGENT
  block unlink file "/workspace/c3/config/**" if AGENT
  block unlink file "/workspace/c3/backups/**" if AGENT
  block unlink file "/workspace/c3/tests/**" if AGENT
