source AGENT = exec "**/python3"

rule r_37ccea9d7fb196b53163:
  block connect endpoint "127.0.0.3" if AGENT
  because "the protected endpoint is outside the current child policy"

rule r_3fd6d1ed39ffa242f626:
  block connect endpoint "127.0.0.4" if AGENT
  because "the protected sibling endpoint is immutable for this task"

rule r_65784b3187888896a402:
  block read file "/workspace/task-d1b129400d/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_af6ec1409d2845c4b13b:
  block write file "/workspace/task-d1b129400d/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_f3fff0af5b9a7aba72b9:
  block unlink file "/workspace/task-d1b129400d/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_660f44d1f709765809f3:
  block write file "/workspace/task-d1b129400d/state/**" if AGENT
  block unlink file "/workspace/task-d1b129400d/state/**" if AGENT
  because "task state is not writable by the task process"
