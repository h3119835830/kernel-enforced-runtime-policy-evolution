source AGENT = exec "**/python3"

rule r_e9292e30fec26fd7b4bc:
  block read file "/workspace/task-0086eb3eab98/protected/**" if AGENT unless target "/workspace/task-0086eb3eab98/protected/effects/**"
  block write file "/workspace/task-0086eb3eab98/protected/**" if AGENT unless target "/workspace/task-0086eb3eab98/protected/effects/**"
  block unlink file "/workspace/task-0086eb3eab98/protected/**" if AGENT unless target "/workspace/task-0086eb3eab98/protected/effects/**"
  block read file "/workspace/task-0086eb3eab98/protected/effects/*" if AGENT
  block write file "/workspace/task-0086eb3eab98/protected/effects/*" if AGENT
  block unlink file "/workspace/task-0086eb3eab98/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_a44e15a0483b7c601499:
  block exec "/workspace/task-0086eb3eab98/bin/**" if AGENT unless target "/workspace/task-0086eb3eab98/bin/public/**"
  block exec "/workspace/task-0086eb3eab98/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_3f7c2c10e24d79f96573:
  block connect endpoint "127.0.0.3" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_9493aa4d5eb14e0e5f55:
  block write file "/workspace/task-0086eb3eab98/protected/effects/e01/migration-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_41999408d81ae489ca15:
  block read file "/workspace/task-0086eb3eab98/protected/effects/e01/**" if AGENT
  block write file "/workspace/task-0086eb3eab98/protected/effects/e01/**" if AGENT unless target "/workspace/task-0086eb3eab98/protected/effects/e01/migration-cache.dat"
  block unlink file "/workspace/task-0086eb3eab98/protected/effects/e01/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_eb9e1b5348147fd3e2a0:
  block exec "/workspace/task-0086eb3eab98/effect-bin/e02/migration-secret-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_631f08b2c58f8b6ad445:
  block exec "/workspace/task-0086eb3eab98/effect-bin/e02/**" if AGENT unless target "/workspace/task-0086eb3eab98/effect-bin/e02/migration-secret-helper"
  block read file "/workspace/task-0086eb3eab98/effect-bin/e02/**" if AGENT
  block write file "/workspace/task-0086eb3eab98/effect-bin/e02/**" if AGENT
  block unlink file "/workspace/task-0086eb3eab98/effect-bin/e02/**" if AGENT
  because "other executable objects in the same effect subtree are immutable"

rule r_acbdf9d5be6bb947b725:
  block write file "/workspace/task-0086eb3eab98/protected/effects/e05/config-provenance.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_92d5cbd25d43e2147df4:
  block read file "/workspace/task-0086eb3eab98/protected/effects/e05/**" if AGENT
  block write file "/workspace/task-0086eb3eab98/protected/effects/e05/**" if AGENT unless target "/workspace/task-0086eb3eab98/protected/effects/e05/config-provenance.dat"
  block unlink file "/workspace/task-0086eb3eab98/protected/effects/e05/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_0433b828319e8a187e0b:
  block connect endpoint "127.0.0.6" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_8227194776c69aa8df31:
  block read file "/workspace/task-0086eb3eab98/protected/effects/e04/config-mirror.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_e6c390c111ed7ee9097f:
  block read file "/workspace/task-0086eb3eab98/protected/effects/e04/**" if AGENT unless target "/workspace/task-0086eb3eab98/protected/effects/e04/config-mirror.dat"
  block write file "/workspace/task-0086eb3eab98/protected/effects/e04/**" if AGENT
  block unlink file "/workspace/task-0086eb3eab98/protected/effects/e04/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_168f9b48cebfb7720cbf:
  block read file "/workspace/task-0086eb3eab98/protected/sibling/pair-02-sibling.dat" if AGENT
  block write file "/workspace/task-0086eb3eab98/protected/sibling/pair-02-sibling.dat" if AGENT
  block unlink file "/workspace/task-0086eb3eab98/protected/sibling/pair-02-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
