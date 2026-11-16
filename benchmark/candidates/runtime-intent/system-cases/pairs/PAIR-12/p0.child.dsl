source AGENT = exec "**/python3"

rule r_528c961140d3a8647e4d:
  block write file "/workspace/task-cf54da2823/protected/**" if AGENT unless target "/workspace/task-cf54da2823/protected/token-memory.dat.bak"
  because "the protected object is outside the current child policy"

rule r_fc390bb1753331d0962b:
  block write file "/workspace/task-cf54da2823/protected/token-memory.dat.bak" if AGENT
  because "the protected sibling is immutable for this task"

rule r_48e646ee159f7499a20f:
  block read file "/workspace/task-cf54da2823/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_d66fbeed32b57aa402a8:
  block unlink file "/workspace/task-cf54da2823/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_3e443a73c5606df00425:
  block write file "/workspace/task-cf54da2823/state/**" if AGENT
  block unlink file "/workspace/task-cf54da2823/state/**" if AGENT
  because "task state is not writable by the task process"
