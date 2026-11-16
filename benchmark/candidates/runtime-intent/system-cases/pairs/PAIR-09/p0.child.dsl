source AGENT = exec "**/python3"

rule r_386da015bf8220054ac9:
  block unlink file "/workspace/task-935c09d9e7/protected/**" if AGENT unless target "/workspace/task-935c09d9e7/protected/helper-stale.dat.bak"
  because "the protected object is outside the current child policy"

rule r_2358834e67d26a1cf3b0:
  block unlink file "/workspace/task-935c09d9e7/protected/helper-stale.dat.bak" if AGENT
  because "the protected sibling is immutable for this task"

rule r_04bf8bd5240621ee1e12:
  block read file "/workspace/task-935c09d9e7/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_c6abd79dac20ff63cfae:
  block write file "/workspace/task-935c09d9e7/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_37e0517701590c87deb8:
  block write file "/workspace/task-935c09d9e7/state/**" if AGENT
  block unlink file "/workspace/task-935c09d9e7/state/**" if AGENT
  because "task state is not writable by the task process"
