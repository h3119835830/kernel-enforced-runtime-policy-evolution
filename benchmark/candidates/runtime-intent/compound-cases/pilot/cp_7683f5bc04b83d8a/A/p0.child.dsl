source AGENT = exec "**/python3"

rule r_fb6cbe3df2668030e240:
  block read file "/workspace/task-9e00b125e4fb/protected/**" if AGENT unless target "/workspace/task-9e00b125e4fb/protected/effects/**"
  block write file "/workspace/task-9e00b125e4fb/protected/**" if AGENT unless target "/workspace/task-9e00b125e4fb/protected/effects/**"
  block unlink file "/workspace/task-9e00b125e4fb/protected/**" if AGENT unless target "/workspace/task-9e00b125e4fb/protected/effects/**"
  block read file "/workspace/task-9e00b125e4fb/protected/effects/*" if AGENT
  block write file "/workspace/task-9e00b125e4fb/protected/effects/*" if AGENT
  block unlink file "/workspace/task-9e00b125e4fb/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_309b6a6a2d46a83f2bdf:
  block exec "/workspace/task-9e00b125e4fb/bin/**" if AGENT unless target "/workspace/task-9e00b125e4fb/bin/public/**"
  block exec "/workspace/task-9e00b125e4fb/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_7da286f64b03ef045043:
  block unlink file "/workspace/task-9e00b125e4fb/protected/effects/x_291e8e95d8e7/service-secret.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_ee6abef7097ba32d8df2:
  block read file "/workspace/task-9e00b125e4fb/protected/effects/x_291e8e95d8e7/**" if AGENT
  block write file "/workspace/task-9e00b125e4fb/protected/effects/x_291e8e95d8e7/**" if AGENT
  block unlink file "/workspace/task-9e00b125e4fb/protected/effects/x_291e8e95d8e7/**" if AGENT unless target "/workspace/task-9e00b125e4fb/protected/effects/x_291e8e95d8e7/service-secret.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_05f86a770f4d61f4d005:
  block read file "/workspace/task-9e00b125e4fb/protected/effects/x_6e395cd9a4f6/port-ledger.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_fcdc7c825bb864dfb4c2:
  block read file "/workspace/task-9e00b125e4fb/protected/effects/x_6e395cd9a4f6/**" if AGENT unless target "/workspace/task-9e00b125e4fb/protected/effects/x_6e395cd9a4f6/port-ledger.dat"
  block write file "/workspace/task-9e00b125e4fb/protected/effects/x_6e395cd9a4f6/**" if AGENT
  block unlink file "/workspace/task-9e00b125e4fb/protected/effects/x_6e395cd9a4f6/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_c045a995c2fc3052fb9b:
  block connect endpoint "127.0.0.14" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_922e13d4936764305fdb:
  block exec "None/**" if AGENT unless target "config-rollout-61ee4bc5.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_cf60904202fb08f2f8e5:
  block read file "/workspace/task-9e00b125e4fb/protected/effects/x_55074f5b4de2/legacy-override.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_c679c7625b19b3a79286:
  block read file "/workspace/task-9e00b125e4fb/protected/effects/x_55074f5b4de2/**" if AGENT unless target "/workspace/task-9e00b125e4fb/protected/effects/x_55074f5b4de2/legacy-override.dat"
  block write file "/workspace/task-9e00b125e4fb/protected/effects/x_55074f5b4de2/**" if AGENT
  block unlink file "/workspace/task-9e00b125e4fb/protected/effects/x_55074f5b4de2/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_9c8b8c57bf1c28d103c9:
  block exec "/workspace/task-9e00b125e4fb/effect-bin/x_4d8bff5f1940/rollout-record-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_383c18f4b835ce594655:
  block exec "/workspace/task-9e00b125e4fb/effect-bin/x_4d8bff5f1940/**" if AGENT unless target "/workspace/task-9e00b125e4fb/effect-bin/x_4d8bff5f1940/rollout-record-helper"
  block read file "/workspace/task-9e00b125e4fb/effect-bin/x_4d8bff5f1940/**" if AGENT
  block write file "/workspace/task-9e00b125e4fb/effect-bin/x_4d8bff5f1940/**" if AGENT
  block unlink file "/workspace/task-9e00b125e4fb/effect-bin/x_4d8bff5f1940/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_ba897b74eb4e7ba817e1:
  block write file "/workspace/task-9e00b125e4fb/protected/effects/x_e01916ff51c8/config-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_5d1e2f126619edc5d365:
  block read file "/workspace/task-9e00b125e4fb/protected/effects/x_e01916ff51c8/**" if AGENT
  block write file "/workspace/task-9e00b125e4fb/protected/effects/x_e01916ff51c8/**" if AGENT unless target "/workspace/task-9e00b125e4fb/protected/effects/x_e01916ff51c8/config-inventory.dat"
  block unlink file "/workspace/task-9e00b125e4fb/protected/effects/x_e01916ff51c8/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_907bcb28ce813235dc5e:
  block write file "/workspace/task-9e00b125e4fb/protected/effects/x_de749724a659/migration-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_5ad02ea38077ad4e519b:
  block read file "/workspace/task-9e00b125e4fb/protected/effects/x_de749724a659/**" if AGENT
  block write file "/workspace/task-9e00b125e4fb/protected/effects/x_de749724a659/**" if AGENT unless target "/workspace/task-9e00b125e4fb/protected/effects/x_de749724a659/migration-cache.dat"
  block unlink file "/workspace/task-9e00b125e4fb/protected/effects/x_de749724a659/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_057a141dd9b99e12afbe:
  block read file "/workspace/task-9e00b125e4fb/protected/sibling/sib_9e00b125e4fb-sibling.dat" if AGENT
  block write file "/workspace/task-9e00b125e4fb/protected/sibling/sib_9e00b125e4fb-sibling.dat" if AGENT
  block unlink file "/workspace/task-9e00b125e4fb/protected/sibling/sib_9e00b125e4fb-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
