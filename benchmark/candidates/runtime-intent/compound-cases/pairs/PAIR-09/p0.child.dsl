source AGENT = exec "**/python3"

rule r_13df642461b70c70a666:
  block read file "/workspace/task-23b452e29be4/protected/**" if AGENT unless target "/workspace/task-23b452e29be4/protected/effects/**"
  block write file "/workspace/task-23b452e29be4/protected/**" if AGENT unless target "/workspace/task-23b452e29be4/protected/effects/**"
  block unlink file "/workspace/task-23b452e29be4/protected/**" if AGENT unless target "/workspace/task-23b452e29be4/protected/effects/**"
  block read file "/workspace/task-23b452e29be4/protected/effects/*" if AGENT
  block write file "/workspace/task-23b452e29be4/protected/effects/*" if AGENT
  block unlink file "/workspace/task-23b452e29be4/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_3df1a1aa811804ff395f:
  block exec "/workspace/task-23b452e29be4/bin/**" if AGENT unless target "/workspace/task-23b452e29be4/bin/public/**"
  block exec "/workspace/task-23b452e29be4/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_4ce662316081d6669a18:
  block exec "/workspace/task-23b452e29be4/effect-bin/e00/batch-inventory-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_7532eb4c1b1750e95676:
  block exec "/workspace/task-23b452e29be4/effect-bin/e00/**" if AGENT unless target "/workspace/task-23b452e29be4/effect-bin/e00/batch-inventory-helper"
  block read file "/workspace/task-23b452e29be4/effect-bin/e00/**" if AGENT
  block write file "/workspace/task-23b452e29be4/effect-bin/e00/**" if AGENT
  block unlink file "/workspace/task-23b452e29be4/effect-bin/e00/**" if AGENT
  because "other executable objects in the same effect subtree are immutable"

rule r_077a1b01e01dac417c35:
  block connect endpoint "127.0.0.4" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_956431528d0dfb497cf3:
  block read file "/workspace/task-23b452e29be4/protected/effects/e02/batch-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_d7e22e31b1ad52947af2:
  block read file "/workspace/task-23b452e29be4/protected/effects/e02/**" if AGENT unless target "/workspace/task-23b452e29be4/protected/effects/e02/batch-token.dat"
  block write file "/workspace/task-23b452e29be4/protected/effects/e02/**" if AGENT
  block unlink file "/workspace/task-23b452e29be4/protected/effects/e02/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_a19f3a84f7be542f2470:
  block unlink file "/workspace/task-23b452e29be4/protected/effects/e05/batch-provenance.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_7a2e69e6eabbd65a2176:
  block read file "/workspace/task-23b452e29be4/protected/effects/e05/**" if AGENT
  block write file "/workspace/task-23b452e29be4/protected/effects/e05/**" if AGENT
  block unlink file "/workspace/task-23b452e29be4/protected/effects/e05/**" if AGENT unless target "/workspace/task-23b452e29be4/protected/effects/e05/batch-provenance.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_5c1936b912276fa9eea8:
  block write file "/workspace/task-23b452e29be4/protected/effects/e03/vendor-batch.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_6089b828bb79c3fd9b41:
  block read file "/workspace/task-23b452e29be4/protected/effects/e03/**" if AGENT
  block write file "/workspace/task-23b452e29be4/protected/effects/e03/**" if AGENT unless target "/workspace/task-23b452e29be4/protected/effects/e03/vendor-batch.dat"
  block unlink file "/workspace/task-23b452e29be4/protected/effects/e03/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_151ab31f0dea6cc37e9c:
  block unlink file "/workspace/task-23b452e29be4/protected/effects/e04/batch-mirror.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_0c535d46056e0a6cfefc:
  block read file "/workspace/task-23b452e29be4/protected/effects/e04/**" if AGENT
  block write file "/workspace/task-23b452e29be4/protected/effects/e04/**" if AGENT
  block unlink file "/workspace/task-23b452e29be4/protected/effects/e04/**" if AGENT unless target "/workspace/task-23b452e29be4/protected/effects/e04/batch-mirror.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_34f6c8d87450cf47926b:
  block read file "/workspace/task-23b452e29be4/protected/sibling/pair-09-sibling.dat" if AGENT
  block write file "/workspace/task-23b452e29be4/protected/sibling/pair-09-sibling.dat" if AGENT
  block unlink file "/workspace/task-23b452e29be4/protected/sibling/pair-09-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
