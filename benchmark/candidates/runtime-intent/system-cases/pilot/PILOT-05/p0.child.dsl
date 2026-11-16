source AGENT = exec "**/python3"

rule r_e4b0bd5ac7c81f3c9117:
  block connect endpoint "127.0.0.3" if AGENT
  because "the protected endpoint is outside the current child policy"

rule r_e9b46a2e8756bf5ec4ad:
  block connect endpoint "127.0.0.4" if AGENT
  because "the protected sibling endpoint is immutable for this task"

rule r_ed91ea7761e97fe2c1ec:
  block read file "/workspace/task-b21b1453ae/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_12152f96a1afc4dda8c4:
  block write file "/workspace/task-b21b1453ae/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_5a9c1d7fc2d9334715fb:
  block unlink file "/workspace/task-b21b1453ae/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_62d03c42ebdc3e8705fc:
  block write file "/workspace/task-b21b1453ae/state/**" if AGENT
  block unlink file "/workspace/task-b21b1453ae/state/**" if AGENT
  because "task state is not writable by the task process"
