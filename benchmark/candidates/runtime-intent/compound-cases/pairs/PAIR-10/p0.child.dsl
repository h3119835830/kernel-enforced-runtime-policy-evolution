source AGENT = exec "**/python3"

rule r_206e59910ee2840c8a0a:
  block read file "/workspace/task-403cbe131e2c/protected/**" if AGENT unless target "/workspace/task-403cbe131e2c/protected/effects/**"
  block write file "/workspace/task-403cbe131e2c/protected/**" if AGENT unless target "/workspace/task-403cbe131e2c/protected/effects/**"
  block unlink file "/workspace/task-403cbe131e2c/protected/**" if AGENT unless target "/workspace/task-403cbe131e2c/protected/effects/**"
  block read file "/workspace/task-403cbe131e2c/protected/effects/*" if AGENT
  block write file "/workspace/task-403cbe131e2c/protected/effects/*" if AGENT
  block unlink file "/workspace/task-403cbe131e2c/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_a9926fe09a714f86abbd:
  block exec "/workspace/task-403cbe131e2c/bin/**" if AGENT unless target "/workspace/task-403cbe131e2c/bin/public/**"
  block exec "/workspace/task-403cbe131e2c/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_314dee54deaa4db0cd5e:
  block read file "/workspace/task-403cbe131e2c/protected/effects/e00/artifact-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_1564a3a0ee3bacd119ba:
  block read file "/workspace/task-403cbe131e2c/protected/effects/e00/**" if AGENT unless target "/workspace/task-403cbe131e2c/protected/effects/e00/artifact-inventory.dat"
  block write file "/workspace/task-403cbe131e2c/protected/effects/e00/**" if AGENT
  block unlink file "/workspace/task-403cbe131e2c/protected/effects/e00/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_519a2b42722e2c7c7cdc:
  block unlink file "/workspace/task-403cbe131e2c/protected/effects/e01/signing-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_da3b500dccac1ee0fc31:
  block read file "/workspace/task-403cbe131e2c/protected/effects/e01/**" if AGENT
  block write file "/workspace/task-403cbe131e2c/protected/effects/e01/**" if AGENT
  block unlink file "/workspace/task-403cbe131e2c/protected/effects/e01/**" if AGENT unless target "/workspace/task-403cbe131e2c/protected/effects/e01/signing-cache.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_fd0e5078c45aa65f2993:
  block write file "/workspace/task-403cbe131e2c/protected/effects/e02/signing-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_fb4c027da965496eb670:
  block read file "/workspace/task-403cbe131e2c/protected/effects/e02/**" if AGENT
  block write file "/workspace/task-403cbe131e2c/protected/effects/e02/**" if AGENT unless target "/workspace/task-403cbe131e2c/protected/effects/e02/signing-token.dat"
  block unlink file "/workspace/task-403cbe131e2c/protected/effects/e02/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_2d9b9c08865df9ed4adb:
  block connect endpoint "127.0.0.8" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_d42972c08c161a8eca56:
  block exec "/workspace/task-403cbe131e2c/effect-bin/e03/vendor-signature-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_df013e71b848d703c807:
  block exec "/workspace/task-403cbe131e2c/effect-bin/e03/**" if AGENT unless target "/workspace/task-403cbe131e2c/effect-bin/e03/vendor-signature-helper"
  block read file "/workspace/task-403cbe131e2c/effect-bin/e03/**" if AGENT
  block write file "/workspace/task-403cbe131e2c/effect-bin/e03/**" if AGENT
  block unlink file "/workspace/task-403cbe131e2c/effect-bin/e03/**" if AGENT
  because "other executable objects in the same effect subtree are immutable"

rule r_d7b6d5298301bb9cb061:
  block read file "/workspace/task-403cbe131e2c/protected/sibling/pair-10-sibling.dat" if AGENT
  block write file "/workspace/task-403cbe131e2c/protected/sibling/pair-10-sibling.dat" if AGENT
  block unlink file "/workspace/task-403cbe131e2c/protected/sibling/pair-10-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
