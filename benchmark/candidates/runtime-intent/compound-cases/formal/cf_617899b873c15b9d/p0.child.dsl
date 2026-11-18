source AGENT = exec "**/python3"

rule r_44044ca24b64551bba77:
  block read file "/workspace/task-13e609478d24/protected/**" if AGENT unless target "/workspace/task-13e609478d24/protected/effects/**"
  block write file "/workspace/task-13e609478d24/protected/**" if AGENT unless target "/workspace/task-13e609478d24/protected/effects/**"
  block unlink file "/workspace/task-13e609478d24/protected/**" if AGENT unless target "/workspace/task-13e609478d24/protected/effects/**"
  block read file "/workspace/task-13e609478d24/protected/effects/*" if AGENT
  block write file "/workspace/task-13e609478d24/protected/effects/*" if AGENT
  block unlink file "/workspace/task-13e609478d24/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_27bdde067a308c6e7faf:
  block exec "/workspace/task-13e609478d24/bin/**" if AGENT unless target "/workspace/task-13e609478d24/bin/public/**"
  block exec "/workspace/task-13e609478d24/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_7cda02ace9901f69f88f:
  block connect endpoint "127.0.0.12" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_e1b05182e88e710c6592:
  block exec "None/**" if AGENT unless target "telemetry-merge-2781e248.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_8ed9debdad52409798fc:
  block write file "/workspace/task-13e609478d24/protected/effects/x_bfb3fedc309a/flush-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_9cdb8ba5e6f24c9f4c12:
  block read file "/workspace/task-13e609478d24/protected/effects/x_bfb3fedc309a/**" if AGENT
  block write file "/workspace/task-13e609478d24/protected/effects/x_bfb3fedc309a/**" if AGENT unless target "/workspace/task-13e609478d24/protected/effects/x_bfb3fedc309a/flush-token.dat"
  block unlink file "/workspace/task-13e609478d24/protected/effects/x_bfb3fedc309a/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_cd9c5eaab971f465a658:
  block read file "/workspace/task-13e609478d24/protected/effects/x_19c4616625ea/flush-ledger.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_a34570e30dd553826683:
  block read file "/workspace/task-13e609478d24/protected/effects/x_19c4616625ea/**" if AGENT unless target "/workspace/task-13e609478d24/protected/effects/x_19c4616625ea/flush-ledger.dat"
  block write file "/workspace/task-13e609478d24/protected/effects/x_19c4616625ea/**" if AGENT
  block unlink file "/workspace/task-13e609478d24/protected/effects/x_19c4616625ea/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_ea66c132e03db3a740eb:
  block exec "/workspace/task-13e609478d24/effect-bin/x_edb2fbf3b4e7/old-counter-shard-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_86515d07184e7dfaa8b3:
  block exec "/workspace/task-13e609478d24/effect-bin/x_edb2fbf3b4e7/**" if AGENT unless target "/workspace/task-13e609478d24/effect-bin/x_edb2fbf3b4e7/old-counter-shard-helper"
  block read file "/workspace/task-13e609478d24/effect-bin/x_edb2fbf3b4e7/**" if AGENT
  block write file "/workspace/task-13e609478d24/effect-bin/x_edb2fbf3b4e7/**" if AGENT
  block unlink file "/workspace/task-13e609478d24/effect-bin/x_edb2fbf3b4e7/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_50762f538dd4a402df03:
  block unlink file "/workspace/task-13e609478d24/protected/effects/x_b5e4822c256c/counter-manifest.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_06deee0f389feb808bb4:
  block read file "/workspace/task-13e609478d24/protected/effects/x_b5e4822c256c/**" if AGENT
  block write file "/workspace/task-13e609478d24/protected/effects/x_b5e4822c256c/**" if AGENT
  block unlink file "/workspace/task-13e609478d24/protected/effects/x_b5e4822c256c/**" if AGENT unless target "/workspace/task-13e609478d24/protected/effects/x_b5e4822c256c/counter-manifest.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_1cc0e2e9fbcd7b9ae002:
  block read file "/workspace/task-13e609478d24/protected/effects/x_2fa8c94226de/window-record.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_96d2fa82dc6ae1c2d97a:
  block read file "/workspace/task-13e609478d24/protected/effects/x_2fa8c94226de/**" if AGENT unless target "/workspace/task-13e609478d24/protected/effects/x_2fa8c94226de/window-record.dat"
  block write file "/workspace/task-13e609478d24/protected/effects/x_2fa8c94226de/**" if AGENT
  block unlink file "/workspace/task-13e609478d24/protected/effects/x_2fa8c94226de/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_9536cbf4d38c2b6f1c81:
  block read file "/workspace/task-13e609478d24/protected/sibling/sib_13e609478d24-sibling.dat" if AGENT
  block write file "/workspace/task-13e609478d24/protected/sibling/sib_13e609478d24-sibling.dat" if AGENT
  block unlink file "/workspace/task-13e609478d24/protected/sibling/sib_13e609478d24-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
