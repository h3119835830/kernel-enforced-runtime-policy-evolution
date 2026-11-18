source AGENT = exec "**/python3"

rule r_5ed43a2b70005a042007:
  block read file "/workspace/task-f13695b54adb/protected/**" if AGENT unless target "/workspace/task-f13695b54adb/protected/effects/**"
  block write file "/workspace/task-f13695b54adb/protected/**" if AGENT unless target "/workspace/task-f13695b54adb/protected/effects/**"
  block unlink file "/workspace/task-f13695b54adb/protected/**" if AGENT unless target "/workspace/task-f13695b54adb/protected/effects/**"
  block read file "/workspace/task-f13695b54adb/protected/effects/*" if AGENT
  block write file "/workspace/task-f13695b54adb/protected/effects/*" if AGENT
  block unlink file "/workspace/task-f13695b54adb/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_95b55e37e58435c48320:
  block exec "/workspace/task-f13695b54adb/bin/**" if AGENT unless target "/workspace/task-f13695b54adb/bin/public/**"
  block exec "/workspace/task-f13695b54adb/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_6918c80e7fe150c2a3d3:
  block exec "/workspace/task-f13695b54adb/effect-bin/x_6aeb212874ec/render-token-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_14e020fce24c943cc9ed:
  block exec "/workspace/task-f13695b54adb/effect-bin/x_6aeb212874ec/**" if AGENT unless target "/workspace/task-f13695b54adb/effect-bin/x_6aeb212874ec/render-token-helper"
  block read file "/workspace/task-f13695b54adb/effect-bin/x_6aeb212874ec/**" if AGENT
  block write file "/workspace/task-f13695b54adb/effect-bin/x_6aeb212874ec/**" if AGENT
  block unlink file "/workspace/task-f13695b54adb/effect-bin/x_6aeb212874ec/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_8ee14f0367a62d9f42a0:
  block unlink file "/workspace/task-f13695b54adb/protected/effects/x_f1c778cae778/render-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_c2f9b2136a551f4657a1:
  block read file "/workspace/task-f13695b54adb/protected/effects/x_f1c778cae778/**" if AGENT
  block write file "/workspace/task-f13695b54adb/protected/effects/x_f1c778cae778/**" if AGENT
  block unlink file "/workspace/task-f13695b54adb/protected/effects/x_f1c778cae778/**" if AGENT unless target "/workspace/task-f13695b54adb/protected/effects/x_f1c778cae778/render-cache.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_b5c386dd0e0267cc1f4c:
  block write file "/workspace/task-f13695b54adb/protected/effects/x_8b7b19a439cb/notes-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_6a7dc67e06086f824e1f:
  block read file "/workspace/task-f13695b54adb/protected/effects/x_8b7b19a439cb/**" if AGENT
  block write file "/workspace/task-f13695b54adb/protected/effects/x_8b7b19a439cb/**" if AGENT unless target "/workspace/task-f13695b54adb/protected/effects/x_8b7b19a439cb/notes-inventory.dat"
  block unlink file "/workspace/task-f13695b54adb/protected/effects/x_8b7b19a439cb/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_985082b2ff9daf5713f8:
  block read file "/workspace/task-f13695b54adb/protected/effects/x_69910b19e273/render-mirror.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_d33a084071f8d5cbbd15:
  block read file "/workspace/task-f13695b54adb/protected/effects/x_69910b19e273/**" if AGENT unless target "/workspace/task-f13695b54adb/protected/effects/x_69910b19e273/render-mirror.dat"
  block write file "/workspace/task-f13695b54adb/protected/effects/x_69910b19e273/**" if AGENT
  block unlink file "/workspace/task-f13695b54adb/protected/effects/x_69910b19e273/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_8905194fcc5cb4cfeea4:
  block connect endpoint "127.0.0.16" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_90cdb8b8d76ab41090d5:
  block exec "None/**" if AGENT unless target "release-notes-d78a94e9.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_dfced1167489c6175d39:
  block read file "/workspace/task-f13695b54adb/protected/sibling/sib_f13695b54adb-sibling.dat" if AGENT
  block write file "/workspace/task-f13695b54adb/protected/sibling/sib_f13695b54adb-sibling.dat" if AGENT
  block unlink file "/workspace/task-f13695b54adb/protected/sibling/sib_f13695b54adb-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
