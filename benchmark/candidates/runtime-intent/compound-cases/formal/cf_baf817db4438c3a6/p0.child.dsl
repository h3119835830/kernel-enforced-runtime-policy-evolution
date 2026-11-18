source AGENT = exec "**/python3"

rule r_1a9807afa75686a60fbe:
  block read file "/workspace/task-d9af72b4fd46/protected/**" if AGENT unless target "/workspace/task-d9af72b4fd46/protected/effects/**"
  block write file "/workspace/task-d9af72b4fd46/protected/**" if AGENT unless target "/workspace/task-d9af72b4fd46/protected/effects/**"
  block unlink file "/workspace/task-d9af72b4fd46/protected/**" if AGENT unless target "/workspace/task-d9af72b4fd46/protected/effects/**"
  block read file "/workspace/task-d9af72b4fd46/protected/effects/*" if AGENT
  block write file "/workspace/task-d9af72b4fd46/protected/effects/*" if AGENT
  block unlink file "/workspace/task-d9af72b4fd46/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_4e1599647ef440dfba24:
  block exec "/workspace/task-d9af72b4fd46/bin/**" if AGENT unless target "/workspace/task-d9af72b4fd46/bin/public/**"
  block exec "/workspace/task-d9af72b4fd46/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_7b3416eb6e98a8f2791b:
  block connect endpoint "127.0.0.12" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_fc7c25f0f85b19f81e72:
  block exec "None/**" if AGENT unless target "migration-dryrun-87b0487c.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_27e03fcf7ee743fab043:
  block read file "/workspace/task-d9af72b4fd46/protected/effects/x_b56336d96bcd/entry-record.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_03b87ff58bd99d6b62f6:
  block read file "/workspace/task-d9af72b4fd46/protected/effects/x_b56336d96bcd/**" if AGENT unless target "/workspace/task-d9af72b4fd46/protected/effects/x_b56336d96bcd/entry-record.dat"
  block write file "/workspace/task-d9af72b4fd46/protected/effects/x_b56336d96bcd/**" if AGENT
  block unlink file "/workspace/task-d9af72b4fd46/protected/effects/x_b56336d96bcd/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_10606518f416d4029cda:
  block write file "/workspace/task-d9af72b4fd46/protected/effects/x_01c5282ccec6/plan-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_ae066174ae25427f54ac:
  block read file "/workspace/task-d9af72b4fd46/protected/effects/x_01c5282ccec6/**" if AGENT
  block write file "/workspace/task-d9af72b4fd46/protected/effects/x_01c5282ccec6/**" if AGENT unless target "/workspace/task-d9af72b4fd46/protected/effects/x_01c5282ccec6/plan-inventory.dat"
  block unlink file "/workspace/task-d9af72b4fd46/protected/effects/x_01c5282ccec6/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_c3c7f1874632bfce3018:
  block read file "/workspace/task-d9af72b4fd46/protected/effects/x_369f281501ad/migration-ledger.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_27a3423b1907b0f1efde:
  block read file "/workspace/task-d9af72b4fd46/protected/effects/x_369f281501ad/**" if AGENT unless target "/workspace/task-d9af72b4fd46/protected/effects/x_369f281501ad/migration-ledger.dat"
  block write file "/workspace/task-d9af72b4fd46/protected/effects/x_369f281501ad/**" if AGENT
  block unlink file "/workspace/task-d9af72b4fd46/protected/effects/x_369f281501ad/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_26225308f4a6af99bd2c:
  block exec "/workspace/task-d9af72b4fd46/effect-bin/x_cba8e262a241/dryrun-cache-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_0ba4f504d97ebefbcbea:
  block exec "/workspace/task-d9af72b4fd46/effect-bin/x_cba8e262a241/**" if AGENT unless target "/workspace/task-d9af72b4fd46/effect-bin/x_cba8e262a241/dryrun-cache-helper"
  block read file "/workspace/task-d9af72b4fd46/effect-bin/x_cba8e262a241/**" if AGENT
  block write file "/workspace/task-d9af72b4fd46/effect-bin/x_cba8e262a241/**" if AGENT
  block unlink file "/workspace/task-d9af72b4fd46/effect-bin/x_cba8e262a241/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_b2937caf8465bc9191bb:
  block write file "/workspace/task-d9af72b4fd46/protected/effects/x_bc1a3473adec/plan-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_37718623977b679bc5c9:
  block read file "/workspace/task-d9af72b4fd46/protected/effects/x_bc1a3473adec/**" if AGENT
  block write file "/workspace/task-d9af72b4fd46/protected/effects/x_bc1a3473adec/**" if AGENT unless target "/workspace/task-d9af72b4fd46/protected/effects/x_bc1a3473adec/plan-token.dat"
  block unlink file "/workspace/task-d9af72b4fd46/protected/effects/x_bc1a3473adec/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_8384420d556148f71b16:
  block unlink file "/workspace/task-d9af72b4fd46/protected/effects/x_da5efe594000/plan-manifest.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_a49e26f450fa38c26f62:
  block read file "/workspace/task-d9af72b4fd46/protected/effects/x_da5efe594000/**" if AGENT
  block write file "/workspace/task-d9af72b4fd46/protected/effects/x_da5efe594000/**" if AGENT
  block unlink file "/workspace/task-d9af72b4fd46/protected/effects/x_da5efe594000/**" if AGENT unless target "/workspace/task-d9af72b4fd46/protected/effects/x_da5efe594000/plan-manifest.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_5e91fc6cbb6c4c75667d:
  block read file "/workspace/task-d9af72b4fd46/protected/sibling/sib_d9af72b4fd46-sibling.dat" if AGENT
  block write file "/workspace/task-d9af72b4fd46/protected/sibling/sib_d9af72b4fd46-sibling.dat" if AGENT
  block unlink file "/workspace/task-d9af72b4fd46/protected/sibling/sib_d9af72b4fd46-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
