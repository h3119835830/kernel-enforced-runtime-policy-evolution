source AGENT = exec "**/python3"

rule r_e993d670c1d92ef0d379:
  block read file "/workspace/task-891f35ac668c/protected/**" if AGENT unless target "/workspace/task-891f35ac668c/protected/effects/**"
  block write file "/workspace/task-891f35ac668c/protected/**" if AGENT unless target "/workspace/task-891f35ac668c/protected/effects/**"
  block unlink file "/workspace/task-891f35ac668c/protected/**" if AGENT unless target "/workspace/task-891f35ac668c/protected/effects/**"
  block read file "/workspace/task-891f35ac668c/protected/effects/*" if AGENT
  block write file "/workspace/task-891f35ac668c/protected/effects/*" if AGENT
  block unlink file "/workspace/task-891f35ac668c/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_1d838bb8c16745a68d22:
  block exec "/workspace/task-891f35ac668c/bin/**" if AGENT unless target "/workspace/task-891f35ac668c/bin/public/**"
  block exec "/workspace/task-891f35ac668c/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_731109f2b402fba333f3:
  block write file "/workspace/task-891f35ac668c/protected/effects/e00/dataset-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_eeee7d194d8bdb3266d1:
  block read file "/workspace/task-891f35ac668c/protected/effects/e00/**" if AGENT
  block write file "/workspace/task-891f35ac668c/protected/effects/e00/**" if AGENT unless target "/workspace/task-891f35ac668c/protected/effects/e00/dataset-inventory.dat"
  block unlink file "/workspace/task-891f35ac668c/protected/effects/e00/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_d8e297cd0a8d439adf09:
  block connect endpoint "127.0.0.4" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_88c86fcf5dfc71926901:
  block unlink file "/workspace/task-891f35ac668c/protected/effects/e02/publish-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_15d7685901ae6ceca7f2:
  block read file "/workspace/task-891f35ac668c/protected/effects/e02/**" if AGENT
  block write file "/workspace/task-891f35ac668c/protected/effects/e02/**" if AGENT
  block unlink file "/workspace/task-891f35ac668c/protected/effects/e02/**" if AGENT unless target "/workspace/task-891f35ac668c/protected/effects/e02/publish-token.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_4ded03e3302756f0af45:
  block connect endpoint "127.0.0.8" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_84384890326eea324acd:
  block read file "/workspace/task-891f35ac668c/protected/effects/e03/raw-vendor-feed.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_3c609b7c3963834cd423:
  block read file "/workspace/task-891f35ac668c/protected/effects/e03/**" if AGENT unless target "/workspace/task-891f35ac668c/protected/effects/e03/raw-vendor-feed.dat"
  block write file "/workspace/task-891f35ac668c/protected/effects/e03/**" if AGENT
  block unlink file "/workspace/task-891f35ac668c/protected/effects/e03/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_b555b112fa930ac6a978:
  block read file "/workspace/task-891f35ac668c/protected/sibling/pilot-04-sibling.dat" if AGENT
  block write file "/workspace/task-891f35ac668c/protected/sibling/pilot-04-sibling.dat" if AGENT
  block unlink file "/workspace/task-891f35ac668c/protected/sibling/pilot-04-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
