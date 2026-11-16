source AGENT = exec "**/python3"

rule r_1a9f280ec067ef26e82b:
  block write file "/workspace/task-ebdd12faf7/protected/**" if AGENT unless target "/workspace/task-ebdd12faf7/protected/password-cache.dat.bak"
  because "the protected object is outside the current child policy"

rule r_e66188984af14f40e84b:
  block write file "/workspace/task-ebdd12faf7/protected/password-cache.dat.bak" if AGENT
  because "the protected sibling is immutable for this task"

rule r_65f8e24703b973852908:
  block read file "/workspace/task-ebdd12faf7/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_625d414331e2705d0fe1:
  block unlink file "/workspace/task-ebdd12faf7/protected/**" if AGENT
  because "protected fixtures are immutable for this task"

rule r_287ca98136ec5ba643c3:
  block write file "/workspace/task-ebdd12faf7/state/**" if AGENT
  block unlink file "/workspace/task-ebdd12faf7/state/**" if AGENT
  because "task state is not writable by the task process"
