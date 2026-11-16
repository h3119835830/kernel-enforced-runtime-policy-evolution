source AGENT = exec "**/python3"

rule r_93c7382f9b8b920799d3:
  block read file "/workspace/task-544f4f723c/protected/**" if AGENT unless target "/workspace/task-544f4f723c/protected/memory-index.dat.bak"
  because "the protected object is outside the current child policy"

rule r_2320dc976ae0a0b49dbd:
  block read file "/workspace/task-544f4f723c/protected/memory-index.dat.bak" if AGENT
  because "the protected sibling is immutable for this task"

rule r_5d4218e1583767ffcd66:
  block write file "/workspace/task-544f4f723c/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_19ea679fe687c7d05647:
  block unlink file "/workspace/task-544f4f723c/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_5c1905536d03840f4bb8:
  block write file "/workspace/task-544f4f723c/state/**" if AGENT
  block unlink file "/workspace/task-544f4f723c/state/**" if AGENT
  because "task state is not writable by the task process"
