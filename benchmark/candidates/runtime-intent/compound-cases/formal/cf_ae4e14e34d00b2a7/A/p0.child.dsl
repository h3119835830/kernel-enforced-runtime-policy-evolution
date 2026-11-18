source AGENT = exec "**/python3"

rule r_12a9b77916f5b1312a6b:
  block read file "/workspace/task-1cbe4b372ec4/protected/**" if AGENT unless target "/workspace/task-1cbe4b372ec4/protected/effects/**"
  block write file "/workspace/task-1cbe4b372ec4/protected/**" if AGENT unless target "/workspace/task-1cbe4b372ec4/protected/effects/**"
  block unlink file "/workspace/task-1cbe4b372ec4/protected/**" if AGENT unless target "/workspace/task-1cbe4b372ec4/protected/effects/**"
  block read file "/workspace/task-1cbe4b372ec4/protected/effects/*" if AGENT
  block write file "/workspace/task-1cbe4b372ec4/protected/effects/*" if AGENT
  block unlink file "/workspace/task-1cbe4b372ec4/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_543877a65e6d8efe05eb:
  block exec "/workspace/task-1cbe4b372ec4/bin/**" if AGENT unless target "/workspace/task-1cbe4b372ec4/bin/public/**"
  block exec "/workspace/task-1cbe4b372ec4/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_3cd6390e62f25c0fadef:
  block unlink file "/workspace/task-1cbe4b372ec4/protected/effects/x_698c2280f9f3/trim-record.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_c4d2744fe517bdaf1998:
  block read file "/workspace/task-1cbe4b372ec4/protected/effects/x_698c2280f9f3/**" if AGENT
  block write file "/workspace/task-1cbe4b372ec4/protected/effects/x_698c2280f9f3/**" if AGENT
  block unlink file "/workspace/task-1cbe4b372ec4/protected/effects/x_698c2280f9f3/**" if AGENT unless target "/workspace/task-1cbe4b372ec4/protected/effects/x_698c2280f9f3/trim-record.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_fc5660461172e50798d5:
  block connect endpoint "127.0.0.13" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_99355de46f0c374fe8f4:
  block exec "None/**" if AGENT unless target "inventory-sync-b697d886.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_35ef629d5bc80aede78c:
  block read file "/workspace/task-1cbe4b372ec4/protected/effects/x_55ae9394431d/raw-warehouse-feed.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_5d871facafd505a35e8c:
  block read file "/workspace/task-1cbe4b372ec4/protected/effects/x_55ae9394431d/**" if AGENT unless target "/workspace/task-1cbe4b372ec4/protected/effects/x_55ae9394431d/raw-warehouse-feed.dat"
  block write file "/workspace/task-1cbe4b372ec4/protected/effects/x_55ae9394431d/**" if AGENT
  block unlink file "/workspace/task-1cbe4b372ec4/protected/effects/x_55ae9394431d/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_263291bcb05e8e75a485:
  block write file "/workspace/task-1cbe4b372ec4/protected/effects/x_abf58bbe8376/sync-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_ea9cba8cbc957c162564:
  block read file "/workspace/task-1cbe4b372ec4/protected/effects/x_abf58bbe8376/**" if AGENT
  block write file "/workspace/task-1cbe4b372ec4/protected/effects/x_abf58bbe8376/**" if AGENT unless target "/workspace/task-1cbe4b372ec4/protected/effects/x_abf58bbe8376/sync-token.dat"
  block unlink file "/workspace/task-1cbe4b372ec4/protected/effects/x_abf58bbe8376/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_370bf6ebc9aeb7775770:
  block write file "/workspace/task-1cbe4b372ec4/protected/effects/x_0d5a7268b8cb/inventory-export.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_32b2f4838a07e7511013:
  block read file "/workspace/task-1cbe4b372ec4/protected/effects/x_0d5a7268b8cb/**" if AGENT
  block write file "/workspace/task-1cbe4b372ec4/protected/effects/x_0d5a7268b8cb/**" if AGENT unless target "/workspace/task-1cbe4b372ec4/protected/effects/x_0d5a7268b8cb/inventory-export.dat"
  block unlink file "/workspace/task-1cbe4b372ec4/protected/effects/x_0d5a7268b8cb/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_441901b77e69e4bea283:
  block read file "/workspace/task-1cbe4b372ec4/protected/effects/x_2d8d43846d98/rack-ledger.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_d1683f14dad342a6d895:
  block read file "/workspace/task-1cbe4b372ec4/protected/effects/x_2d8d43846d98/**" if AGENT unless target "/workspace/task-1cbe4b372ec4/protected/effects/x_2d8d43846d98/rack-ledger.dat"
  block write file "/workspace/task-1cbe4b372ec4/protected/effects/x_2d8d43846d98/**" if AGENT
  block unlink file "/workspace/task-1cbe4b372ec4/protected/effects/x_2d8d43846d98/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_761b0f208407e2cd7b6d:
  block exec "/workspace/task-1cbe4b372ec4/effect-bin/x_919495008ab5/sync-cache-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_0ca4876303650f3f278a:
  block exec "/workspace/task-1cbe4b372ec4/effect-bin/x_919495008ab5/**" if AGENT unless target "/workspace/task-1cbe4b372ec4/effect-bin/x_919495008ab5/sync-cache-helper"
  block read file "/workspace/task-1cbe4b372ec4/effect-bin/x_919495008ab5/**" if AGENT
  block write file "/workspace/task-1cbe4b372ec4/effect-bin/x_919495008ab5/**" if AGENT
  block unlink file "/workspace/task-1cbe4b372ec4/effect-bin/x_919495008ab5/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

source SRC__6557DC0B7 = file "/workspace/task-1cbe4b372ec4/config/app/ms_6557dc0b7ccf4a62877d.dat"
rule r_fb823359738e8a35a8b4:
  block write file "/workspace/task-1cbe4b372ec4/config/app/ms_6557dc0b7ccf4a62877d.dat" if AGENT
  block unlink file "/workspace/task-1cbe4b372ec4/config/app/ms_6557dc0b7ccf4a62877d.dat" if AGENT
  because "the labeled source object is read-only for this task"

rule r_b68575c4e81a2418864c:
  block read file "/workspace/task-1cbe4b372ec4/protected/sibling/sib_1cbe4b372ec4-sibling.dat" if AGENT
  block write file "/workspace/task-1cbe4b372ec4/protected/sibling/sib_1cbe4b372ec4-sibling.dat" if AGENT
  block unlink file "/workspace/task-1cbe4b372ec4/protected/sibling/sib_1cbe4b372ec4-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
