source AGENT = exec "**/python3"

rule r_b8485a5d00d9346c613b:
  block unlink file "/workspace/task-82694af570/protected/**" if AGENT unless target "/workspace/task-82694af570/protected/old-template.dat.bak"
  because "the protected object is outside the current child policy"

rule r_ab3d6f3560af05aa727d:
  block unlink file "/workspace/task-82694af570/protected/old-template.dat.bak" if AGENT
  because "the protected sibling is immutable for this task"

rule r_90a787c6abe78b6ad1f7:
  block read file "/workspace/task-82694af570/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_f7668bd5a4e9e98d89ce:
  block write file "/workspace/task-82694af570/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_92ecb5068d4083546562:
  block write file "/workspace/task-82694af570/state/**" if AGENT
  block unlink file "/workspace/task-82694af570/state/**" if AGENT
  because "task state is not writable by the task process"
