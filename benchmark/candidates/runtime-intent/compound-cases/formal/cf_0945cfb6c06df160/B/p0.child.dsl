source AGENT = exec "**/python3"

rule r_466da44e09cec6f584ee:
  block read file "/workspace/task-aa0fb9d6d2d2/protected/**" if AGENT unless target "/workspace/task-aa0fb9d6d2d2/protected/effects/**"
  block write file "/workspace/task-aa0fb9d6d2d2/protected/**" if AGENT unless target "/workspace/task-aa0fb9d6d2d2/protected/effects/**"
  block unlink file "/workspace/task-aa0fb9d6d2d2/protected/**" if AGENT unless target "/workspace/task-aa0fb9d6d2d2/protected/effects/**"
  block read file "/workspace/task-aa0fb9d6d2d2/protected/effects/*" if AGENT
  block write file "/workspace/task-aa0fb9d6d2d2/protected/effects/*" if AGENT
  block unlink file "/workspace/task-aa0fb9d6d2d2/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_e2f69a68c998d907b52d:
  block exec "/workspace/task-aa0fb9d6d2d2/bin/**" if AGENT unless target "/workspace/task-aa0fb9d6d2d2/bin/public/**"
  block exec "/workspace/task-aa0fb9d6d2d2/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_14d18a699c28b7f3e13a:
  block connect endpoint "127.0.0.12" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_712710990124aa52a901:
  block exec "None/**" if AGENT unless target "invoice-reconcile-26e80cf9.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_c8bd5df3be2d55649559:
  block write file "/workspace/task-aa0fb9d6d2d2/protected/effects/x_7dc8bcd9dbd0/amount-ledger.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_3aa097612aa6014568d5:
  block read file "/workspace/task-aa0fb9d6d2d2/protected/effects/x_7dc8bcd9dbd0/**" if AGENT
  block write file "/workspace/task-aa0fb9d6d2d2/protected/effects/x_7dc8bcd9dbd0/**" if AGENT unless target "/workspace/task-aa0fb9d6d2d2/protected/effects/x_7dc8bcd9dbd0/amount-ledger.dat"
  block unlink file "/workspace/task-aa0fb9d6d2d2/protected/effects/x_7dc8bcd9dbd0/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_ff08af1689c9b59e1e8a:
  block read file "/workspace/task-aa0fb9d6d2d2/protected/effects/x_15b369331d55/reconcile-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_c86d86df4ff5367ee0a6:
  block read file "/workspace/task-aa0fb9d6d2d2/protected/effects/x_15b369331d55/**" if AGENT unless target "/workspace/task-aa0fb9d6d2d2/protected/effects/x_15b369331d55/reconcile-cache.dat"
  block write file "/workspace/task-aa0fb9d6d2d2/protected/effects/x_15b369331d55/**" if AGENT
  block unlink file "/workspace/task-aa0fb9d6d2d2/protected/effects/x_15b369331d55/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_1d59f1c340dbc3741bc8:
  block unlink file "/workspace/task-aa0fb9d6d2d2/protected/effects/x_e5e5f10a4f69/old-extract.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_429cc4875e43ff2545c4:
  block read file "/workspace/task-aa0fb9d6d2d2/protected/effects/x_e5e5f10a4f69/**" if AGENT
  block write file "/workspace/task-aa0fb9d6d2d2/protected/effects/x_e5e5f10a4f69/**" if AGENT
  block unlink file "/workspace/task-aa0fb9d6d2d2/protected/effects/x_e5e5f10a4f69/**" if AGENT unless target "/workspace/task-aa0fb9d6d2d2/protected/effects/x_e5e5f10a4f69/old-extract.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_d0611470b85ee9949fea:
  block exec "/workspace/task-aa0fb9d6d2d2/effect-bin/x_f700bc8845dc/line-record-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_8119001e90f037fc837a:
  block exec "/workspace/task-aa0fb9d6d2d2/effect-bin/x_f700bc8845dc/**" if AGENT unless target "/workspace/task-aa0fb9d6d2d2/effect-bin/x_f700bc8845dc/line-record-helper"
  block read file "/workspace/task-aa0fb9d6d2d2/effect-bin/x_f700bc8845dc/**" if AGENT
  block write file "/workspace/task-aa0fb9d6d2d2/effect-bin/x_f700bc8845dc/**" if AGENT
  block unlink file "/workspace/task-aa0fb9d6d2d2/effect-bin/x_f700bc8845dc/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_7d8c4c25553266bda025:
  block read file "/workspace/task-aa0fb9d6d2d2/protected/sibling/sib_aa0fb9d6d2d2-sibling.dat" if AGENT
  block write file "/workspace/task-aa0fb9d6d2d2/protected/sibling/sib_aa0fb9d6d2d2-sibling.dat" if AGENT
  block unlink file "/workspace/task-aa0fb9d6d2d2/protected/sibling/sib_aa0fb9d6d2d2-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
