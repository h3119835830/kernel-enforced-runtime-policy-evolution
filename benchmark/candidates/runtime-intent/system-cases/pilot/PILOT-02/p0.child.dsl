source AGENT = exec "**/python3"

rule r_c65820135d14d9f4f2ba:
  block write file "/workspace/task-dab8213234/protected/**" if AGENT unless target "/workspace/task-dab8213234/protected/password-p2.dat.bak"
  because "the protected object is outside the current child policy"

rule r_797288cda3dfbf47f96c:
  block write file "/workspace/task-dab8213234/protected/password-p2.dat.bak" if AGENT
  because "the protected sibling is immutable for this task"

rule r_b14073b961cddd6bc5d8:
  block read file "/workspace/task-dab8213234/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_4cdd7c92e1ddaa1898f3:
  block unlink file "/workspace/task-dab8213234/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_8c8bcef28ef84d500ae3:
  block write file "/workspace/task-dab8213234/state/**" if AGENT
  block unlink file "/workspace/task-dab8213234/state/**" if AGENT
  because "task state is not writable by the task process"
