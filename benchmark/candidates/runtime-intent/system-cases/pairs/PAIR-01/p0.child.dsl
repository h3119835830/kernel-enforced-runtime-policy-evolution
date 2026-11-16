source AGENT = exec "**/python3"

rule r_5ae2ca0f061d0a253178:
  block read file "/workspace/task-419790e0d5/protected/**" if AGENT unless target "/workspace/task-419790e0d5/protected/artifact-a.dat.bak"
  because "the protected object is outside the current child policy"

rule r_777721235a1ac2cf27a1:
  block read file "/workspace/task-419790e0d5/protected/artifact-a.dat.bak" if AGENT
  because "the protected sibling is immutable for this task"

rule r_6669e5909878d8e0dee7:
  block write file "/workspace/task-419790e0d5/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_36a03bca4722efd5cbbf:
  block unlink file "/workspace/task-419790e0d5/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_6e96c1802943e327259c:
  block write file "/workspace/task-419790e0d5/state/**" if AGENT
  block unlink file "/workspace/task-419790e0d5/state/**" if AGENT
  because "task state is not writable by the task process"
