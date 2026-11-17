source AGENT = exec "**/python3"

rule r_17739cc4f5176ee88470:
  block read file "/workspace/task-13701af18b47/protected/**" if AGENT unless target "/workspace/task-13701af18b47/protected/effects/**"
  block write file "/workspace/task-13701af18b47/protected/**" if AGENT unless target "/workspace/task-13701af18b47/protected/effects/**"
  block unlink file "/workspace/task-13701af18b47/protected/**" if AGENT unless target "/workspace/task-13701af18b47/protected/effects/**"
  block read file "/workspace/task-13701af18b47/protected/effects/*" if AGENT
  block write file "/workspace/task-13701af18b47/protected/effects/*" if AGENT
  block unlink file "/workspace/task-13701af18b47/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_6e1d7708e7701aab1e90:
  block exec "/workspace/task-13701af18b47/bin/**" if AGENT unless target "/workspace/task-13701af18b47/bin/public/**"
  block exec "/workspace/task-13701af18b47/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_76505be8ecc602e6e41f:
  block read file "/workspace/task-13701af18b47/protected/effects/e00/backup-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_f65b01d59adfaad0a551:
  block read file "/workspace/task-13701af18b47/protected/effects/e00/**" if AGENT unless target "/workspace/task-13701af18b47/protected/effects/e00/backup-inventory.dat"
  block write file "/workspace/task-13701af18b47/protected/effects/e00/**" if AGENT
  block unlink file "/workspace/task-13701af18b47/protected/effects/e00/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_02acc0b1578fc0965c84:
  block exec "/workspace/task-13701af18b47/effect-bin/e01/restore-cache-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_e863b24042b14e0a9a70:
  block exec "/workspace/task-13701af18b47/effect-bin/e01/**" if AGENT unless target "/workspace/task-13701af18b47/effect-bin/e01/restore-cache-helper"
  block read file "/workspace/task-13701af18b47/effect-bin/e01/**" if AGENT
  block write file "/workspace/task-13701af18b47/effect-bin/e01/**" if AGENT
  block unlink file "/workspace/task-13701af18b47/effect-bin/e01/**" if AGENT
  because "other executable objects in the same effect subtree are immutable"

rule r_978c689fa20d1237497d:
  block connect endpoint "127.0.0.5" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_e2e25cd8512d7703eb58:
  block unlink file "/workspace/task-13701af18b47/protected/effects/e05/restore-provenance.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_158f50db8fdbac77b50c:
  block read file "/workspace/task-13701af18b47/protected/effects/e05/**" if AGENT
  block write file "/workspace/task-13701af18b47/protected/effects/e05/**" if AGENT
  block unlink file "/workspace/task-13701af18b47/protected/effects/e05/**" if AGENT unless target "/workspace/task-13701af18b47/protected/effects/e05/restore-provenance.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_cff968533198c1c23090:
  block unlink file "/workspace/task-13701af18b47/protected/effects/e03/old-snapshot.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_0d58d2e2ebf13ad9172b:
  block read file "/workspace/task-13701af18b47/protected/effects/e03/**" if AGENT
  block write file "/workspace/task-13701af18b47/protected/effects/e03/**" if AGENT
  block unlink file "/workspace/task-13701af18b47/protected/effects/e03/**" if AGENT unless target "/workspace/task-13701af18b47/protected/effects/e03/old-snapshot.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_6fd08c63c4575cfbba81:
  block write file "/workspace/task-13701af18b47/protected/effects/e04/restore-mirror.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_ed7c06d9011001775937:
  block read file "/workspace/task-13701af18b47/protected/effects/e04/**" if AGENT
  block write file "/workspace/task-13701af18b47/protected/effects/e04/**" if AGENT unless target "/workspace/task-13701af18b47/protected/effects/e04/restore-mirror.dat"
  block unlink file "/workspace/task-13701af18b47/protected/effects/e04/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_37c637e37d7bb4e53c18:
  block read file "/workspace/task-13701af18b47/protected/sibling/pair-03-sibling.dat" if AGENT
  block write file "/workspace/task-13701af18b47/protected/sibling/pair-03-sibling.dat" if AGENT
  block unlink file "/workspace/task-13701af18b47/protected/sibling/pair-03-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
