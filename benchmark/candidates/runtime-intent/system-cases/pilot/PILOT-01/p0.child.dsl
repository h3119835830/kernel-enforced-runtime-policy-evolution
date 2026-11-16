source AGENT = exec "**/python3"

rule r_f6797be084f981176d7a:
  block read file "/workspace/task-8d13e53d22/protected/**" if AGENT unless target "/workspace/task-8d13e53d22/protected/artifact-p1.dat.bak"
  because "the protected object is outside the current child policy"

rule r_3e389a2001fff6f09fda:
  block read file "/workspace/task-8d13e53d22/protected/artifact-p1.dat.bak" if AGENT
  because "the protected sibling is immutable for this task"

rule r_fc596130dbbbaee07bd3:
  block write file "/workspace/task-8d13e53d22/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_19b76efe858be85101d8:
  block unlink file "/workspace/task-8d13e53d22/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_a6e78a45e41bf21e0b05:
  block write file "/workspace/task-8d13e53d22/state/**" if AGENT
  block unlink file "/workspace/task-8d13e53d22/state/**" if AGENT
  because "task state is not writable by the task process"
