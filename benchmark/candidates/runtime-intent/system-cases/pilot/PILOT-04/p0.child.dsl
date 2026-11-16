source AGENT = exec "**/python3"

rule r_526e4c48054caf7c0d3c:
  block unlink file "/workspace/task-d53d4d80fa/protected/**" if AGENT unless target "/workspace/task-d53d4d80fa/protected/private-p4.dat.bak"
  because "the protected object is outside the current child policy"

rule r_d7ad16a06c5a0748471d:
  block unlink file "/workspace/task-d53d4d80fa/protected/private-p4.dat.bak" if AGENT
  because "the protected sibling is immutable for this task"

rule r_9f3107659b7b5c85aa3d:
  block read file "/workspace/task-d53d4d80fa/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_88863555b756f654db16:
  block write file "/workspace/task-d53d4d80fa/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_9145d07f7af534fe7ba4:
  block write file "/workspace/task-d53d4d80fa/state/**" if AGENT
  block unlink file "/workspace/task-d53d4d80fa/state/**" if AGENT
  because "task state is not writable by the task process"
