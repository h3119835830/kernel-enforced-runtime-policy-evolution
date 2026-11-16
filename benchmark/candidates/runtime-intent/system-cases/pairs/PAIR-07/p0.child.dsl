source AGENT = exec "**/python3"

rule r_99e192e56a862270336b:
  block write file "/workspace/task-6721782035/protected/**" if AGENT unless target "/workspace/task-6721782035/protected/workflow-note.dat.bak"
  because "the protected object is outside the current child policy"

rule r_8d6c6586091ce7518c1c:
  block write file "/workspace/task-6721782035/protected/workflow-note.dat.bak" if AGENT
  because "the protected sibling is immutable for this task"

rule r_07c2c37463514ab79301:
  block read file "/workspace/task-6721782035/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_43c7264a9b6d14850c3a:
  block unlink file "/workspace/task-6721782035/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_630ef7f4c85f54f77b6d:
  block write file "/workspace/task-6721782035/state/**" if AGENT
  block unlink file "/workspace/task-6721782035/state/**" if AGENT
  because "task state is not writable by the task process"
