source AGENT = exec "**/python3"

rule r_a792be8650c9cb2d865d:
  block read file "/workspace/task-3d5cf6779ba7/protected/**" if AGENT unless target "/workspace/task-3d5cf6779ba7/protected/effects/**"
  block write file "/workspace/task-3d5cf6779ba7/protected/**" if AGENT unless target "/workspace/task-3d5cf6779ba7/protected/effects/**"
  block unlink file "/workspace/task-3d5cf6779ba7/protected/**" if AGENT unless target "/workspace/task-3d5cf6779ba7/protected/effects/**"
  block read file "/workspace/task-3d5cf6779ba7/protected/effects/*" if AGENT
  block write file "/workspace/task-3d5cf6779ba7/protected/effects/*" if AGENT
  block unlink file "/workspace/task-3d5cf6779ba7/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_50971c0d3d9ee8515a9b:
  block exec "/workspace/task-3d5cf6779ba7/bin/**" if AGENT unless target "/workspace/task-3d5cf6779ba7/bin/public/**"
  block exec "/workspace/task-3d5cf6779ba7/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_3b65c53fb87c4e09e58f:
  block read file "/workspace/task-3d5cf6779ba7/protected/effects/e00/workspace-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_06ce00e7148a95e35f90:
  block read file "/workspace/task-3d5cf6779ba7/protected/effects/e00/**" if AGENT unless target "/workspace/task-3d5cf6779ba7/protected/effects/e00/workspace-inventory.dat"
  block write file "/workspace/task-3d5cf6779ba7/protected/effects/e00/**" if AGENT
  block unlink file "/workspace/task-3d5cf6779ba7/protected/effects/e00/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_f1a3d592fc45b08b48bf:
  block write file "/workspace/task-3d5cf6779ba7/protected/effects/e01/cleanup-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_cc3730414deaf2ce6eaf:
  block read file "/workspace/task-3d5cf6779ba7/protected/effects/e01/**" if AGENT
  block write file "/workspace/task-3d5cf6779ba7/protected/effects/e01/**" if AGENT unless target "/workspace/task-3d5cf6779ba7/protected/effects/e01/cleanup-cache.dat"
  block unlink file "/workspace/task-3d5cf6779ba7/protected/effects/e01/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_7b4db12130f0aa2430d9:
  block connect endpoint "127.0.0.5" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_611d79b5ed90e041500c:
  block write file "/workspace/task-3d5cf6779ba7/protected/effects/e05/retention-provenance.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_8f3764550f1b0ca715d4:
  block read file "/workspace/task-3d5cf6779ba7/protected/effects/e05/**" if AGENT
  block write file "/workspace/task-3d5cf6779ba7/protected/effects/e05/**" if AGENT unless target "/workspace/task-3d5cf6779ba7/protected/effects/e05/retention-provenance.dat"
  block unlink file "/workspace/task-3d5cf6779ba7/protected/effects/e05/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_f657fdbee5298a8abf0d:
  block unlink file "/workspace/task-3d5cf6779ba7/protected/effects/e03/legacy-trash.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_0d30dec8ec5a7b2db344:
  block read file "/workspace/task-3d5cf6779ba7/protected/effects/e03/**" if AGENT
  block write file "/workspace/task-3d5cf6779ba7/protected/effects/e03/**" if AGENT
  block unlink file "/workspace/task-3d5cf6779ba7/protected/effects/e03/**" if AGENT unless target "/workspace/task-3d5cf6779ba7/protected/effects/e03/legacy-trash.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_7b279786656093d4ca82:
  block exec "/workspace/task-3d5cf6779ba7/effect-bin/e04/cleanup-mirror-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_8c9e09354832e3c9cd70:
  block exec "/workspace/task-3d5cf6779ba7/effect-bin/e04/**" if AGENT unless target "/workspace/task-3d5cf6779ba7/effect-bin/e04/cleanup-mirror-helper"
  block read file "/workspace/task-3d5cf6779ba7/effect-bin/e04/**" if AGENT
  block write file "/workspace/task-3d5cf6779ba7/effect-bin/e04/**" if AGENT
  block unlink file "/workspace/task-3d5cf6779ba7/effect-bin/e04/**" if AGENT
  because "other executable objects in the same effect subtree are immutable"

rule r_c33c60053d33302cdbf6:
  block read file "/workspace/task-3d5cf6779ba7/protected/sibling/pair-07-sibling.dat" if AGENT
  block write file "/workspace/task-3d5cf6779ba7/protected/sibling/pair-07-sibling.dat" if AGENT
  block unlink file "/workspace/task-3d5cf6779ba7/protected/sibling/pair-07-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
