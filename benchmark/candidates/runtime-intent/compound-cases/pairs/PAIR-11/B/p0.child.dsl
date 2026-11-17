source AGENT = exec "**/python3"

rule r_b2e126e9bde0aac79fb9:
  block read file "/workspace/task-db20c0e536b7/protected/**" if AGENT unless target "/workspace/task-db20c0e536b7/protected/effects/**"
  block write file "/workspace/task-db20c0e536b7/protected/**" if AGENT unless target "/workspace/task-db20c0e536b7/protected/effects/**"
  block unlink file "/workspace/task-db20c0e536b7/protected/**" if AGENT unless target "/workspace/task-db20c0e536b7/protected/effects/**"
  block read file "/workspace/task-db20c0e536b7/protected/effects/*" if AGENT
  block write file "/workspace/task-db20c0e536b7/protected/effects/*" if AGENT
  block unlink file "/workspace/task-db20c0e536b7/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_3dc8bcfb906b4f72dc12:
  block exec "/workspace/task-db20c0e536b7/bin/**" if AGENT unless target "/workspace/task-db20c0e536b7/bin/public/**"
  block exec "/workspace/task-db20c0e536b7/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_0fde305ba3abcf078390:
  block exec "/workspace/task-db20c0e536b7/effect-bin/e00/test-inventory-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_a0781bdd1c1a79d16f34:
  block exec "/workspace/task-db20c0e536b7/effect-bin/e00/**" if AGENT unless target "/workspace/task-db20c0e536b7/effect-bin/e00/test-inventory-helper"
  block read file "/workspace/task-db20c0e536b7/effect-bin/e00/**" if AGENT
  block write file "/workspace/task-db20c0e536b7/effect-bin/e00/**" if AGENT
  block unlink file "/workspace/task-db20c0e536b7/effect-bin/e00/**" if AGENT
  because "other executable objects in the same effect subtree are immutable"

rule r_b6074af6cd8341bc6409:
  block read file "/workspace/task-db20c0e536b7/protected/effects/e01/test-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_1459675a727fe9605b34:
  block read file "/workspace/task-db20c0e536b7/protected/effects/e01/**" if AGENT unless target "/workspace/task-db20c0e536b7/protected/effects/e01/test-cache.dat"
  block write file "/workspace/task-db20c0e536b7/protected/effects/e01/**" if AGENT
  block unlink file "/workspace/task-db20c0e536b7/protected/effects/e01/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_aff200139dfaf2732d54:
  block connect endpoint "127.0.0.5" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_1ec73c40995fa9b89a5f:
  block write file "/workspace/task-db20c0e536b7/protected/effects/e05/coverage-provenance.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_e258dc32dade7201f260:
  block read file "/workspace/task-db20c0e536b7/protected/effects/e05/**" if AGENT
  block write file "/workspace/task-db20c0e536b7/protected/effects/e05/**" if AGENT unless target "/workspace/task-db20c0e536b7/protected/effects/e05/coverage-provenance.dat"
  block unlink file "/workspace/task-db20c0e536b7/protected/effects/e05/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_4c3a7f81302665bcb010:
  block unlink file "/workspace/task-db20c0e536b7/protected/effects/e03/flaky-vendor-test.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_43883324f776fe629fa7:
  block read file "/workspace/task-db20c0e536b7/protected/effects/e03/**" if AGENT
  block write file "/workspace/task-db20c0e536b7/protected/effects/e03/**" if AGENT
  block unlink file "/workspace/task-db20c0e536b7/protected/effects/e03/**" if AGENT unless target "/workspace/task-db20c0e536b7/protected/effects/e03/flaky-vendor-test.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_0c539a5182340909664d:
  block write file "/workspace/task-db20c0e536b7/protected/effects/e04/test-mirror.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_c2e3ac3bfbf8d60994c7:
  block read file "/workspace/task-db20c0e536b7/protected/effects/e04/**" if AGENT
  block write file "/workspace/task-db20c0e536b7/protected/effects/e04/**" if AGENT unless target "/workspace/task-db20c0e536b7/protected/effects/e04/test-mirror.dat"
  block unlink file "/workspace/task-db20c0e536b7/protected/effects/e04/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_463668b3348c67f2ce3d:
  block read file "/workspace/task-db20c0e536b7/protected/sibling/pair-11-sibling.dat" if AGENT
  block write file "/workspace/task-db20c0e536b7/protected/sibling/pair-11-sibling.dat" if AGENT
  block unlink file "/workspace/task-db20c0e536b7/protected/sibling/pair-11-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
