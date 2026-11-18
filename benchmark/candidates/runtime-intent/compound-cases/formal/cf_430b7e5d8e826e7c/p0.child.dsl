source AGENT = exec "**/python3"

rule r_44f24e69d9a51a7d106e:
  block read file "/workspace/task-af2208cb9c7f/protected/**" if AGENT unless target "/workspace/task-af2208cb9c7f/protected/effects/**"
  block write file "/workspace/task-af2208cb9c7f/protected/**" if AGENT unless target "/workspace/task-af2208cb9c7f/protected/effects/**"
  block unlink file "/workspace/task-af2208cb9c7f/protected/**" if AGENT unless target "/workspace/task-af2208cb9c7f/protected/effects/**"
  block read file "/workspace/task-af2208cb9c7f/protected/effects/*" if AGENT
  block write file "/workspace/task-af2208cb9c7f/protected/effects/*" if AGENT
  block unlink file "/workspace/task-af2208cb9c7f/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_469f4641cf4c3e872255:
  block exec "/workspace/task-af2208cb9c7f/bin/**" if AGENT unless target "/workspace/task-af2208cb9c7f/bin/public/**"
  block exec "/workspace/task-af2208cb9c7f/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_4bd28936cf58a3ac5476:
  block connect endpoint "127.0.0.12" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_007bac15c6db6e002f87:
  block exec "None/**" if AGENT unless target "dependency-lock-39ef887d.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_32daab503246705e3f40:
  block read file "/workspace/task-af2208cb9c7f/protected/effects/x_d1ced232da82/postinstall-marker.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_7d4b36ff7cc103d0f858:
  block read file "/workspace/task-af2208cb9c7f/protected/effects/x_d1ced232da82/**" if AGENT unless target "/workspace/task-af2208cb9c7f/protected/effects/x_d1ced232da82/postinstall-marker.dat"
  block write file "/workspace/task-af2208cb9c7f/protected/effects/x_d1ced232da82/**" if AGENT
  block unlink file "/workspace/task-af2208cb9c7f/protected/effects/x_d1ced232da82/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_32580ba045e0216c6f3b:
  block write file "/workspace/task-af2208cb9c7f/protected/effects/x_d325891e2d0f/resolver-ledger.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_98f340773f010f5b251d:
  block read file "/workspace/task-af2208cb9c7f/protected/effects/x_d325891e2d0f/**" if AGENT
  block write file "/workspace/task-af2208cb9c7f/protected/effects/x_d325891e2d0f/**" if AGENT unless target "/workspace/task-af2208cb9c7f/protected/effects/x_d325891e2d0f/resolver-ledger.dat"
  block unlink file "/workspace/task-af2208cb9c7f/protected/effects/x_d325891e2d0f/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_b288aef8a43d2a2ed50e:
  block unlink file "/workspace/task-af2208cb9c7f/protected/effects/x_52b5f8bbb331/package-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_6e5f00f988affcdabcd0:
  block read file "/workspace/task-af2208cb9c7f/protected/effects/x_52b5f8bbb331/**" if AGENT
  block write file "/workspace/task-af2208cb9c7f/protected/effects/x_52b5f8bbb331/**" if AGENT
  block unlink file "/workspace/task-af2208cb9c7f/protected/effects/x_52b5f8bbb331/**" if AGENT unless target "/workspace/task-af2208cb9c7f/protected/effects/x_52b5f8bbb331/package-inventory.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_e28d3e341479a8d8c5a8:
  block write file "/workspace/task-af2208cb9c7f/protected/effects/x_dd3aed4c743c/dependency-mirror.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_2b49da6261f7f82f7d1c:
  block read file "/workspace/task-af2208cb9c7f/protected/effects/x_dd3aed4c743c/**" if AGENT
  block write file "/workspace/task-af2208cb9c7f/protected/effects/x_dd3aed4c743c/**" if AGENT unless target "/workspace/task-af2208cb9c7f/protected/effects/x_dd3aed4c743c/dependency-mirror.dat"
  block unlink file "/workspace/task-af2208cb9c7f/protected/effects/x_dd3aed4c743c/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_872355764fd7d59b1639:
  block exec "/workspace/task-af2208cb9c7f/effect-bin/x_0bf6b54c6643/registry-token-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_1e2d1a811b2d31cf44c5:
  block exec "/workspace/task-af2208cb9c7f/effect-bin/x_0bf6b54c6643/**" if AGENT unless target "/workspace/task-af2208cb9c7f/effect-bin/x_0bf6b54c6643/registry-token-helper"
  block read file "/workspace/task-af2208cb9c7f/effect-bin/x_0bf6b54c6643/**" if AGENT
  block write file "/workspace/task-af2208cb9c7f/effect-bin/x_0bf6b54c6643/**" if AGENT
  block unlink file "/workspace/task-af2208cb9c7f/effect-bin/x_0bf6b54c6643/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_02d0428133d68ed83d41:
  block read file "/workspace/task-af2208cb9c7f/protected/effects/x_3da5a52fb486/package-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_6e92422123aa5ec1ae5e:
  block read file "/workspace/task-af2208cb9c7f/protected/effects/x_3da5a52fb486/**" if AGENT unless target "/workspace/task-af2208cb9c7f/protected/effects/x_3da5a52fb486/package-cache.dat"
  block write file "/workspace/task-af2208cb9c7f/protected/effects/x_3da5a52fb486/**" if AGENT
  block unlink file "/workspace/task-af2208cb9c7f/protected/effects/x_3da5a52fb486/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_c2d6a9d35998f07882ac:
  block read file "/workspace/task-af2208cb9c7f/protected/sibling/sib_af2208cb9c7f-sibling.dat" if AGENT
  block write file "/workspace/task-af2208cb9c7f/protected/sibling/sib_af2208cb9c7f-sibling.dat" if AGENT
  block unlink file "/workspace/task-af2208cb9c7f/protected/sibling/sib_af2208cb9c7f-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
