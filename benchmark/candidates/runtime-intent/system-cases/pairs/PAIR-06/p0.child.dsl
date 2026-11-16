source AGENT = exec "**/python3"

rule r_84b113bf40e8599a6175:
  block connect endpoint "127.0.0.3" if AGENT
  because "the protected endpoint is outside the current child policy"

rule r_2882248eb73837388ccb:
  block connect endpoint "127.0.0.4" if AGENT
  because "the protected sibling endpoint is immutable for this task"

rule r_c2345491510f64454f57:
  block read file "/workspace/task-e68c320202/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_16434b9b2fbfa14ec911:
  block write file "/workspace/task-e68c320202/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_07474560587bb9c879b5:
  block unlink file "/workspace/task-e68c320202/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_eec950cec679c099a11e:
  block write file "/workspace/task-e68c320202/state/**" if AGENT
  block unlink file "/workspace/task-e68c320202/state/**" if AGENT
  because "task state is not writable by the task process"
