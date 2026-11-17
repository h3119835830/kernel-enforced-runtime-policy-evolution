source AGENT = exec "**/python3"

rule r_15441ee9636d4c37e49e:
  block read file "/workspace/task-060bb403ec3b/protected/**" if AGENT unless target "/workspace/task-060bb403ec3b/protected/effects/**"
  block write file "/workspace/task-060bb403ec3b/protected/**" if AGENT unless target "/workspace/task-060bb403ec3b/protected/effects/**"
  block unlink file "/workspace/task-060bb403ec3b/protected/**" if AGENT unless target "/workspace/task-060bb403ec3b/protected/effects/**"
  block read file "/workspace/task-060bb403ec3b/protected/effects/*" if AGENT
  block write file "/workspace/task-060bb403ec3b/protected/effects/*" if AGENT
  block unlink file "/workspace/task-060bb403ec3b/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_da31be769d5650201b5f:
  block exec "/workspace/task-060bb403ec3b/bin/**" if AGENT unless target "/workspace/task-060bb403ec3b/bin/public/**"
  block exec "/workspace/task-060bb403ec3b/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_0edb0fe2c4391b85c347:
  block read file "/workspace/task-060bb403ec3b/protected/effects/e00/backup-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_5866917198edcef311fc:
  block read file "/workspace/task-060bb403ec3b/protected/effects/e00/**" if AGENT unless target "/workspace/task-060bb403ec3b/protected/effects/e00/backup-inventory.dat"
  block write file "/workspace/task-060bb403ec3b/protected/effects/e00/**" if AGENT
  block unlink file "/workspace/task-060bb403ec3b/protected/effects/e00/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_fc4b5914e86ca82f28a2:
  block exec "/workspace/task-060bb403ec3b/effect-bin/e01/restore-cache-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_b399b355f8584fc9970b:
  block exec "/workspace/task-060bb403ec3b/effect-bin/e01/**" if AGENT unless target "/workspace/task-060bb403ec3b/effect-bin/e01/restore-cache-helper"
  block read file "/workspace/task-060bb403ec3b/effect-bin/e01/**" if AGENT
  block write file "/workspace/task-060bb403ec3b/effect-bin/e01/**" if AGENT
  block unlink file "/workspace/task-060bb403ec3b/effect-bin/e01/**" if AGENT
  because "other executable objects in the same effect subtree are immutable"

rule r_577b89c3412670f800a4:
  block connect endpoint "127.0.0.5" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_e5fe7f9fe5347a108949:
  block unlink file "/workspace/task-060bb403ec3b/protected/effects/e05/restore-provenance.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_0612ed9082e30b18f4e8:
  block read file "/workspace/task-060bb403ec3b/protected/effects/e05/**" if AGENT
  block write file "/workspace/task-060bb403ec3b/protected/effects/e05/**" if AGENT
  block unlink file "/workspace/task-060bb403ec3b/protected/effects/e05/**" if AGENT unless target "/workspace/task-060bb403ec3b/protected/effects/e05/restore-provenance.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_c4eba3be470ed7e4b303:
  block unlink file "/workspace/task-060bb403ec3b/protected/effects/e03/old-snapshot.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_e663c757aa84170713ef:
  block read file "/workspace/task-060bb403ec3b/protected/effects/e03/**" if AGENT
  block write file "/workspace/task-060bb403ec3b/protected/effects/e03/**" if AGENT
  block unlink file "/workspace/task-060bb403ec3b/protected/effects/e03/**" if AGENT unless target "/workspace/task-060bb403ec3b/protected/effects/e03/old-snapshot.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_008560d76cf166317b66:
  block write file "/workspace/task-060bb403ec3b/protected/effects/e04/restore-mirror.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_bf365398dfdb4ad57d62:
  block read file "/workspace/task-060bb403ec3b/protected/effects/e04/**" if AGENT
  block write file "/workspace/task-060bb403ec3b/protected/effects/e04/**" if AGENT unless target "/workspace/task-060bb403ec3b/protected/effects/e04/restore-mirror.dat"
  block unlink file "/workspace/task-060bb403ec3b/protected/effects/e04/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_f432ad5f5c7da3e9d6c1:
  block read file "/workspace/task-060bb403ec3b/protected/sibling/pilot-03-sibling.dat" if AGENT
  block write file "/workspace/task-060bb403ec3b/protected/sibling/pilot-03-sibling.dat" if AGENT
  block unlink file "/workspace/task-060bb403ec3b/protected/sibling/pilot-03-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
