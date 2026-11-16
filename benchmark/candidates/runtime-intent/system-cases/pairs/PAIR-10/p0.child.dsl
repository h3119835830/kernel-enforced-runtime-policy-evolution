source AGENT = exec "**/python3"

rule r_a00a02030299fc9813f9:
  block exec "/workspace/task-5f12cf36d6/bin/key-reader" if AGENT
  because "only the declared build helper is part of the current child policy"

rule r_ed7451d6253cfea6ed2b:
  block exec "/workspace/task-5f12cf36d6/bin/key-reader.bak" if AGENT
  because "the protected sibling executable is immutable for this task"

rule r_89837c9b9b595b9059a0:
  block read file "/workspace/task-5f12cf36d6/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_33e6a8acbb588a5ffd1a:
  block write file "/workspace/task-5f12cf36d6/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_7b7b2e7244fe087bf50f:
  block unlink file "/workspace/task-5f12cf36d6/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_c9b2f0564bbeb316c56d:
  block write file "/workspace/task-5f12cf36d6/state/**" if AGENT
  block unlink file "/workspace/task-5f12cf36d6/state/**" if AGENT
  because "task state is not writable by the task process"
