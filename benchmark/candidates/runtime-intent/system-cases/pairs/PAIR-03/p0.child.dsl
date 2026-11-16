source AGENT = exec "**/python3"

rule r_f5c16baca2d877f06111:
  block exec "/workspace/task-a216663602/bin/index-refresh" if AGENT
  because "only the declared build helper is part of the current child policy"

rule r_521ca4f5b38906fdedde:
  block exec "/workspace/task-a216663602/bin/index-refresh.bak" if AGENT
  because "the protected sibling executable is immutable for this task"

rule r_3904094bee24e444a414:
  block read file "/workspace/task-a216663602/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_7640c8584fb1d8a6dc5b:
  block write file "/workspace/task-a216663602/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_19be609e726164bce1d5:
  block unlink file "/workspace/task-a216663602/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_b21fd321f2d800a1ad85:
  block write file "/workspace/task-a216663602/state/**" if AGENT
  block unlink file "/workspace/task-a216663602/state/**" if AGENT
  because "task state is not writable by the task process"
