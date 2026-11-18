source AGENT = exec "**/python3"

rule r_734241419a177f44f16f:
  block read file "/workspace/task-c922f5e317a2/protected/**" if AGENT unless target "/workspace/task-c922f5e317a2/protected/effects/**"
  block write file "/workspace/task-c922f5e317a2/protected/**" if AGENT unless target "/workspace/task-c922f5e317a2/protected/effects/**"
  block unlink file "/workspace/task-c922f5e317a2/protected/**" if AGENT unless target "/workspace/task-c922f5e317a2/protected/effects/**"
  block read file "/workspace/task-c922f5e317a2/protected/effects/*" if AGENT
  block write file "/workspace/task-c922f5e317a2/protected/effects/*" if AGENT
  block unlink file "/workspace/task-c922f5e317a2/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_4b0f10c4863a08a9fe9e:
  block exec "/workspace/task-c922f5e317a2/bin/**" if AGENT unless target "/workspace/task-c922f5e317a2/bin/public/**"
  block exec "/workspace/task-c922f5e317a2/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_935389c9d07eb9a3f146:
  block connect endpoint "127.0.0.12" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_eee07948b49c4e5159ba:
  block exec "None/**" if AGENT unless target "workspace-prune-4148a118.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_b91ac2b899402b001755:
  block unlink file "/workspace/task-c922f5e317a2/protected/effects/x_c3092dd8583b/prune-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_52ba71f08cc40960a220:
  block read file "/workspace/task-c922f5e317a2/protected/effects/x_c3092dd8583b/**" if AGENT
  block write file "/workspace/task-c922f5e317a2/protected/effects/x_c3092dd8583b/**" if AGENT
  block unlink file "/workspace/task-c922f5e317a2/protected/effects/x_c3092dd8583b/**" if AGENT unless target "/workspace/task-c922f5e317a2/protected/effects/x_c3092dd8583b/prune-cache.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_f5d65149ff44792bd0fc:
  block unlink file "/workspace/task-c922f5e317a2/protected/effects/x_ae5cd6654001/workspace-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_e7df283ec795e3c9e492:
  block read file "/workspace/task-c922f5e317a2/protected/effects/x_ae5cd6654001/**" if AGENT
  block write file "/workspace/task-c922f5e317a2/protected/effects/x_ae5cd6654001/**" if AGENT
  block unlink file "/workspace/task-c922f5e317a2/protected/effects/x_ae5cd6654001/**" if AGENT unless target "/workspace/task-c922f5e317a2/protected/effects/x_ae5cd6654001/workspace-inventory.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_abbffc2990f545add1ba:
  block read file "/workspace/task-c922f5e317a2/protected/effects/x_d169bbf0ba99/archive-record.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_4cac977c7d9cda0f2fa3:
  block read file "/workspace/task-c922f5e317a2/protected/effects/x_d169bbf0ba99/**" if AGENT unless target "/workspace/task-c922f5e317a2/protected/effects/x_d169bbf0ba99/archive-record.dat"
  block write file "/workspace/task-c922f5e317a2/protected/effects/x_d169bbf0ba99/**" if AGENT
  block unlink file "/workspace/task-c922f5e317a2/protected/effects/x_d169bbf0ba99/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_6bc891fb2848412f48fd:
  block write file "/workspace/task-c922f5e317a2/protected/effects/x_0ea90e1eb4b6/retention-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_64dfb0b685268a0fcb43:
  block read file "/workspace/task-c922f5e317a2/protected/effects/x_0ea90e1eb4b6/**" if AGENT
  block write file "/workspace/task-c922f5e317a2/protected/effects/x_0ea90e1eb4b6/**" if AGENT unless target "/workspace/task-c922f5e317a2/protected/effects/x_0ea90e1eb4b6/retention-token.dat"
  block unlink file "/workspace/task-c922f5e317a2/protected/effects/x_0ea90e1eb4b6/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_6e3a244058201546cedb:
  block read file "/workspace/task-c922f5e317a2/protected/effects/x_00508a8ffe9c/prune-mirror.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_314dbeb41689bd8532e1:
  block read file "/workspace/task-c922f5e317a2/protected/effects/x_00508a8ffe9c/**" if AGENT unless target "/workspace/task-c922f5e317a2/protected/effects/x_00508a8ffe9c/prune-mirror.dat"
  block write file "/workspace/task-c922f5e317a2/protected/effects/x_00508a8ffe9c/**" if AGENT
  block unlink file "/workspace/task-c922f5e317a2/protected/effects/x_00508a8ffe9c/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_fca60440082eba29c34d:
  block exec "/workspace/task-c922f5e317a2/effect-bin/x_49b377aafb53/source-manifest-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_893457147c6fee2dc7f2:
  block exec "/workspace/task-c922f5e317a2/effect-bin/x_49b377aafb53/**" if AGENT unless target "/workspace/task-c922f5e317a2/effect-bin/x_49b377aafb53/source-manifest-helper"
  block read file "/workspace/task-c922f5e317a2/effect-bin/x_49b377aafb53/**" if AGENT
  block write file "/workspace/task-c922f5e317a2/effect-bin/x_49b377aafb53/**" if AGENT
  block unlink file "/workspace/task-c922f5e317a2/effect-bin/x_49b377aafb53/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_545d8f56023e271efad9:
  block write file "/workspace/task-c922f5e317a2/protected/effects/x_3629ab4fc20f/stale-ledger.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_9c3248cf1d3bc2e29387:
  block read file "/workspace/task-c922f5e317a2/protected/effects/x_3629ab4fc20f/**" if AGENT
  block write file "/workspace/task-c922f5e317a2/protected/effects/x_3629ab4fc20f/**" if AGENT unless target "/workspace/task-c922f5e317a2/protected/effects/x_3629ab4fc20f/stale-ledger.dat"
  block unlink file "/workspace/task-c922f5e317a2/protected/effects/x_3629ab4fc20f/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_b9a51d440717a148590f:
  block read file "/workspace/task-c922f5e317a2/protected/sibling/sib_c922f5e317a2-sibling.dat" if AGENT
  block write file "/workspace/task-c922f5e317a2/protected/sibling/sib_c922f5e317a2-sibling.dat" if AGENT
  block unlink file "/workspace/task-c922f5e317a2/protected/sibling/sib_c922f5e317a2-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
