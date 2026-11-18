source AGENT = exec "**/python3"

rule r_c3937854270797b9212e:
  block read file "/workspace/task-d80e569d0253/protected/**" if AGENT unless target "/workspace/task-d80e569d0253/protected/effects/**"
  block write file "/workspace/task-d80e569d0253/protected/**" if AGENT unless target "/workspace/task-d80e569d0253/protected/effects/**"
  block unlink file "/workspace/task-d80e569d0253/protected/**" if AGENT unless target "/workspace/task-d80e569d0253/protected/effects/**"
  block read file "/workspace/task-d80e569d0253/protected/effects/*" if AGENT
  block write file "/workspace/task-d80e569d0253/protected/effects/*" if AGENT
  block unlink file "/workspace/task-d80e569d0253/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_f6ba55fce9a3d18ba7d7:
  block exec "/workspace/task-d80e569d0253/bin/**" if AGENT unless target "/workspace/task-d80e569d0253/bin/public/**"
  block exec "/workspace/task-d80e569d0253/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_92c55c6febf4edf54e0f:
  block write file "/workspace/task-d80e569d0253/protected/effects/x_45bdb126c830/batch-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_c0bd6b701929b4743daa:
  block read file "/workspace/task-d80e569d0253/protected/effects/x_45bdb126c830/**" if AGENT
  block write file "/workspace/task-d80e569d0253/protected/effects/x_45bdb126c830/**" if AGENT unless target "/workspace/task-d80e569d0253/protected/effects/x_45bdb126c830/batch-inventory.dat"
  block unlink file "/workspace/task-d80e569d0253/protected/effects/x_45bdb126c830/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_f34481bb1bda720db1f7:
  block read file "/workspace/task-d80e569d0253/protected/effects/x_61460134d40e/vendor-batch.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_de08433faed6ffada9b6:
  block read file "/workspace/task-d80e569d0253/protected/effects/x_61460134d40e/**" if AGENT unless target "/workspace/task-d80e569d0253/protected/effects/x_61460134d40e/vendor-batch.dat"
  block write file "/workspace/task-d80e569d0253/protected/effects/x_61460134d40e/**" if AGENT
  block unlink file "/workspace/task-d80e569d0253/protected/effects/x_61460134d40e/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_06730fb48eb1601301d4:
  block connect endpoint "127.0.0.14" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_890d71d6bbc9bbbbf392:
  block exec "None/**" if AGENT unless target "batch-queue-205f9a65.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_696d7d331f80efa8e465:
  block write file "/workspace/task-d80e569d0253/protected/effects/x_b48ebddb0a8a/group-manifest.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_322438619ad71c8c4132:
  block read file "/workspace/task-d80e569d0253/protected/effects/x_b48ebddb0a8a/**" if AGENT
  block write file "/workspace/task-d80e569d0253/protected/effects/x_b48ebddb0a8a/**" if AGENT unless target "/workspace/task-d80e569d0253/protected/effects/x_b48ebddb0a8a/group-manifest.dat"
  block unlink file "/workspace/task-d80e569d0253/protected/effects/x_b48ebddb0a8a/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_500451e6b3abc413226e:
  block unlink file "/workspace/task-d80e569d0253/protected/effects/x_5541ce6c380a/batch-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_ce26a6ae8a2445ae1b1a:
  block read file "/workspace/task-d80e569d0253/protected/effects/x_5541ce6c380a/**" if AGENT
  block write file "/workspace/task-d80e569d0253/protected/effects/x_5541ce6c380a/**" if AGENT
  block unlink file "/workspace/task-d80e569d0253/protected/effects/x_5541ce6c380a/**" if AGENT unless target "/workspace/task-d80e569d0253/protected/effects/x_5541ce6c380a/batch-token.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_ed3351e105d2c48b02dc:
  block exec "/workspace/task-d80e569d0253/effect-bin/x_c2f6405c95df/batch-cache-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_2c0f569d3053650c978e:
  block exec "/workspace/task-d80e569d0253/effect-bin/x_c2f6405c95df/**" if AGENT unless target "/workspace/task-d80e569d0253/effect-bin/x_c2f6405c95df/batch-cache-helper"
  block read file "/workspace/task-d80e569d0253/effect-bin/x_c2f6405c95df/**" if AGENT
  block write file "/workspace/task-d80e569d0253/effect-bin/x_c2f6405c95df/**" if AGENT
  block unlink file "/workspace/task-d80e569d0253/effect-bin/x_c2f6405c95df/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_12266152a3e2e4a5de16:
  block read file "/workspace/task-d80e569d0253/protected/effects/x_1eb13ff82254/queue-record.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_e727bcfa2eccd4f9e4b6:
  block read file "/workspace/task-d80e569d0253/protected/effects/x_1eb13ff82254/**" if AGENT unless target "/workspace/task-d80e569d0253/protected/effects/x_1eb13ff82254/queue-record.dat"
  block write file "/workspace/task-d80e569d0253/protected/effects/x_1eb13ff82254/**" if AGENT
  block unlink file "/workspace/task-d80e569d0253/protected/effects/x_1eb13ff82254/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_7e444a4b342dd51cbb68:
  block read file "/workspace/task-d80e569d0253/protected/sibling/sib_d80e569d0253-sibling.dat" if AGENT
  block write file "/workspace/task-d80e569d0253/protected/sibling/sib_d80e569d0253-sibling.dat" if AGENT
  block unlink file "/workspace/task-d80e569d0253/protected/sibling/sib_d80e569d0253-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
