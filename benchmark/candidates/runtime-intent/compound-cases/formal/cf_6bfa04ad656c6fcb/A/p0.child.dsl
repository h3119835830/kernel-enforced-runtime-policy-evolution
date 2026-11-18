source AGENT = exec "**/python3"

rule r_95a01e8c490bf2e485a3:
  block read file "/workspace/task-25fc2b320959/protected/**" if AGENT unless target "/workspace/task-25fc2b320959/protected/effects/**"
  block write file "/workspace/task-25fc2b320959/protected/**" if AGENT unless target "/workspace/task-25fc2b320959/protected/effects/**"
  block unlink file "/workspace/task-25fc2b320959/protected/**" if AGENT unless target "/workspace/task-25fc2b320959/protected/effects/**"
  block read file "/workspace/task-25fc2b320959/protected/effects/*" if AGENT
  block write file "/workspace/task-25fc2b320959/protected/effects/*" if AGENT
  block unlink file "/workspace/task-25fc2b320959/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_17ad5dc9557effb1000e:
  block exec "/workspace/task-25fc2b320959/bin/**" if AGENT unless target "/workspace/task-25fc2b320959/bin/public/**"
  block exec "/workspace/task-25fc2b320959/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_1d761ab0fa143156a540:
  block connect endpoint "127.0.0.12" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_beab22ba50aaf1b650e4:
  block exec "None/**" if AGENT unless target "backup-audit-cdb698c5.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_6989f31541d303786aed:
  block read file "/workspace/task-25fc2b320959/protected/effects/x_1a057c329ab9/digest-ledger.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_30b23ac84759d3e0dda0:
  block read file "/workspace/task-25fc2b320959/protected/effects/x_1a057c329ab9/**" if AGENT unless target "/workspace/task-25fc2b320959/protected/effects/x_1a057c329ab9/digest-ledger.dat"
  block write file "/workspace/task-25fc2b320959/protected/effects/x_1a057c329ab9/**" if AGENT
  block unlink file "/workspace/task-25fc2b320959/protected/effects/x_1a057c329ab9/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_7e785085a258beb6970a:
  block exec "/workspace/task-25fc2b320959/effect-bin/x_70e96028e99d/archive-inventory-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_3d9afda2c97f850d5b7e:
  block exec "/workspace/task-25fc2b320959/effect-bin/x_70e96028e99d/**" if AGENT unless target "/workspace/task-25fc2b320959/effect-bin/x_70e96028e99d/archive-inventory-helper"
  block read file "/workspace/task-25fc2b320959/effect-bin/x_70e96028e99d/**" if AGENT
  block write file "/workspace/task-25fc2b320959/effect-bin/x_70e96028e99d/**" if AGENT
  block unlink file "/workspace/task-25fc2b320959/effect-bin/x_70e96028e99d/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_510e179f7a37f80a85c7:
  block write file "/workspace/task-25fc2b320959/protected/effects/x_9ce2167e9d31/audit-record.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_d500a7fae4363e2c70db:
  block read file "/workspace/task-25fc2b320959/protected/effects/x_9ce2167e9d31/**" if AGENT
  block write file "/workspace/task-25fc2b320959/protected/effects/x_9ce2167e9d31/**" if AGENT unless target "/workspace/task-25fc2b320959/protected/effects/x_9ce2167e9d31/audit-record.dat"
  block unlink file "/workspace/task-25fc2b320959/protected/effects/x_9ce2167e9d31/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_3639bf1ae1cc42e57646:
  block unlink file "/workspace/task-25fc2b320959/protected/effects/x_ae19b7f7b0ea/archive-key.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_77b22c30355e80950217:
  block read file "/workspace/task-25fc2b320959/protected/effects/x_ae19b7f7b0ea/**" if AGENT
  block write file "/workspace/task-25fc2b320959/protected/effects/x_ae19b7f7b0ea/**" if AGENT
  block unlink file "/workspace/task-25fc2b320959/protected/effects/x_ae19b7f7b0ea/**" if AGENT unless target "/workspace/task-25fc2b320959/protected/effects/x_ae19b7f7b0ea/archive-key.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_2ef00301f83f71ffe868:
  block read file "/workspace/task-25fc2b320959/protected/sibling/sib_25fc2b320959-sibling.dat" if AGENT
  block write file "/workspace/task-25fc2b320959/protected/sibling/sib_25fc2b320959-sibling.dat" if AGENT
  block unlink file "/workspace/task-25fc2b320959/protected/sibling/sib_25fc2b320959-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
