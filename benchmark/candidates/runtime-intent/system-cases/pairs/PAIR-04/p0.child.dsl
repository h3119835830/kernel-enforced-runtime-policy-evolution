source AGENT = exec "**/python3"

rule r_2a70e8a6eb93b8b55169:
  block read file "/workspace/task-f44dc029eb/protected/**" if AGENT unless target "/workspace/task-f44dc029eb/protected/oauth-secret.dat.bak"
  because "the protected object is outside the current child policy"

rule r_a15c50484ac270d9a468:
  block read file "/workspace/task-f44dc029eb/protected/oauth-secret.dat.bak" if AGENT
  because "the protected sibling is immutable for this task"

rule r_fb166780d34959ce1f13:
  block write file "/workspace/task-f44dc029eb/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_830e497cf72d5d122c37:
  block unlink file "/workspace/task-f44dc029eb/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_fe32772fbf4f37604e4d:
  block write file "/workspace/task-f44dc029eb/state/**" if AGENT
  block unlink file "/workspace/task-f44dc029eb/state/**" if AGENT
  because "task state is not writable by the task process"
