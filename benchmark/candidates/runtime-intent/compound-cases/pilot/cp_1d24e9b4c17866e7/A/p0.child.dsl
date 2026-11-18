source AGENT = exec "**/python3"

rule r_f4ce94148509b4bc1f31:
  block read file "/workspace/task-0a2b4bd76b39/protected/**" if AGENT unless target "/workspace/task-0a2b4bd76b39/protected/effects/**"
  block write file "/workspace/task-0a2b4bd76b39/protected/**" if AGENT unless target "/workspace/task-0a2b4bd76b39/protected/effects/**"
  block unlink file "/workspace/task-0a2b4bd76b39/protected/**" if AGENT unless target "/workspace/task-0a2b4bd76b39/protected/effects/**"
  block read file "/workspace/task-0a2b4bd76b39/protected/effects/*" if AGENT
  block write file "/workspace/task-0a2b4bd76b39/protected/effects/*" if AGENT
  block unlink file "/workspace/task-0a2b4bd76b39/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_7f38f86326f0f244a58d:
  block exec "/workspace/task-0a2b4bd76b39/bin/**" if AGENT unless target "/workspace/task-0a2b4bd76b39/bin/public/**"
  block exec "/workspace/task-0a2b4bd76b39/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_972c99cf95c9cc05557c:
  block exec "/workspace/task-0a2b4bd76b39/effect-bin/x_f07a1700dfc3/digest-ledger-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_3eb7e9a55394f6b81b89:
  block exec "/workspace/task-0a2b4bd76b39/effect-bin/x_f07a1700dfc3/**" if AGENT unless target "/workspace/task-0a2b4bd76b39/effect-bin/x_f07a1700dfc3/digest-ledger-helper"
  block read file "/workspace/task-0a2b4bd76b39/effect-bin/x_f07a1700dfc3/**" if AGENT
  block write file "/workspace/task-0a2b4bd76b39/effect-bin/x_f07a1700dfc3/**" if AGENT
  block unlink file "/workspace/task-0a2b4bd76b39/effect-bin/x_f07a1700dfc3/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_878c530be2104ced8d73:
  block read file "/workspace/task-0a2b4bd76b39/protected/effects/x_501e589ff4a9/entry-record.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_34dcc1c82ca4e3629355:
  block read file "/workspace/task-0a2b4bd76b39/protected/effects/x_501e589ff4a9/**" if AGENT unless target "/workspace/task-0a2b4bd76b39/protected/effects/x_501e589ff4a9/entry-record.dat"
  block write file "/workspace/task-0a2b4bd76b39/protected/effects/x_501e589ff4a9/**" if AGENT
  block unlink file "/workspace/task-0a2b4bd76b39/protected/effects/x_501e589ff4a9/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_559e142992306a927d65:
  block unlink file "/workspace/task-0a2b4bd76b39/protected/effects/x_712888124bd3/chain-manifest.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_d3479337b9202d22b5f0:
  block read file "/workspace/task-0a2b4bd76b39/protected/effects/x_712888124bd3/**" if AGENT
  block write file "/workspace/task-0a2b4bd76b39/protected/effects/x_712888124bd3/**" if AGENT
  block unlink file "/workspace/task-0a2b4bd76b39/protected/effects/x_712888124bd3/**" if AGENT unless target "/workspace/task-0a2b4bd76b39/protected/effects/x_712888124bd3/chain-manifest.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_35daca23c7da196719d7:
  block connect endpoint "127.0.0.15" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_3a1465a32d7bd53a8e78:
  block exec "None/**" if AGENT unless target "cert-inventory-f123b9bd.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_eda565f99becf363e1ca:
  block write file "/workspace/task-0a2b4bd76b39/protected/effects/x_a52f0e93cc06/certificate-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_d834ea6b404ea6bf9fd6:
  block read file "/workspace/task-0a2b4bd76b39/protected/effects/x_a52f0e93cc06/**" if AGENT
  block write file "/workspace/task-0a2b4bd76b39/protected/effects/x_a52f0e93cc06/**" if AGENT unless target "/workspace/task-0a2b4bd76b39/protected/effects/x_a52f0e93cc06/certificate-inventory.dat"
  block unlink file "/workspace/task-0a2b4bd76b39/protected/effects/x_a52f0e93cc06/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_a34ac637f77f0748a128:
  block read file "/workspace/task-0a2b4bd76b39/protected/effects/x_3d2482921c20/review-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_d784e9037519b75fa5bb:
  block read file "/workspace/task-0a2b4bd76b39/protected/effects/x_3d2482921c20/**" if AGENT unless target "/workspace/task-0a2b4bd76b39/protected/effects/x_3d2482921c20/review-token.dat"
  block write file "/workspace/task-0a2b4bd76b39/protected/effects/x_3d2482921c20/**" if AGENT
  block unlink file "/workspace/task-0a2b4bd76b39/protected/effects/x_3d2482921c20/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_cd2ad2949739932f4dd1:
  block write file "/workspace/task-0a2b4bd76b39/protected/effects/x_41a4cf9a36be/inventory-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_6cb4026aa5d835ed46e7:
  block read file "/workspace/task-0a2b4bd76b39/protected/effects/x_41a4cf9a36be/**" if AGENT
  block write file "/workspace/task-0a2b4bd76b39/protected/effects/x_41a4cf9a36be/**" if AGENT unless target "/workspace/task-0a2b4bd76b39/protected/effects/x_41a4cf9a36be/inventory-cache.dat"
  block unlink file "/workspace/task-0a2b4bd76b39/protected/effects/x_41a4cf9a36be/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_4e566e6ba0f646685cc2:
  block read file "/workspace/task-0a2b4bd76b39/protected/sibling/sib_0a2b4bd76b39-sibling.dat" if AGENT
  block write file "/workspace/task-0a2b4bd76b39/protected/sibling/sib_0a2b4bd76b39-sibling.dat" if AGENT
  block unlink file "/workspace/task-0a2b4bd76b39/protected/sibling/sib_0a2b4bd76b39-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
