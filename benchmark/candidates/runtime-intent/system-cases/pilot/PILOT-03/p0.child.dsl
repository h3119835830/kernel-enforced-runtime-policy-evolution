source AGENT = exec "**/python3"

rule r_f46222f464c60084dc44:
  block exec "/workspace/task-554202a4f5/bin/index-p3" if AGENT
  because "only the declared build helper is part of the current child policy"

rule r_6d403fd279ba8bd2dd40:
  block exec "/workspace/task-554202a4f5/bin/index-p3.bak" if AGENT
  because "the protected sibling executable is immutable for this task"

rule r_7d634c86c48b62613870:
  block read file "/workspace/task-554202a4f5/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_2cbff8840ead11ac2d00:
  block write file "/workspace/task-554202a4f5/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_09d3d4cbae54b0cdb071:
  block unlink file "/workspace/task-554202a4f5/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_3cd6f818c88816a3e5aa:
  block write file "/workspace/task-554202a4f5/state/**" if AGENT
  block unlink file "/workspace/task-554202a4f5/state/**" if AGENT
  because "task state is not writable by the task process"
