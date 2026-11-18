source AGENT = exec "**/python3"

rule r_d7acae6454743b5dd973:
  block read file "/workspace/task-c208b3e064c1/protected/**" if AGENT unless target "/workspace/task-c208b3e064c1/protected/effects/**"
  block write file "/workspace/task-c208b3e064c1/protected/**" if AGENT unless target "/workspace/task-c208b3e064c1/protected/effects/**"
  block unlink file "/workspace/task-c208b3e064c1/protected/**" if AGENT unless target "/workspace/task-c208b3e064c1/protected/effects/**"
  block read file "/workspace/task-c208b3e064c1/protected/effects/*" if AGENT
  block write file "/workspace/task-c208b3e064c1/protected/effects/*" if AGENT
  block unlink file "/workspace/task-c208b3e064c1/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_52305971705a1bb64974:
  block exec "/workspace/task-c208b3e064c1/bin/**" if AGENT unless target "/workspace/task-c208b3e064c1/bin/public/**"
  block exec "/workspace/task-c208b3e064c1/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_904a747b10f93e31b2f8:
  block read file "/workspace/task-c208b3e064c1/protected/effects/x_a42b7ccf3fd5/legacy-segment.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_a88cb1061ba293fd9f11:
  block read file "/workspace/task-c208b3e064c1/protected/effects/x_a42b7ccf3fd5/**" if AGENT unless target "/workspace/task-c208b3e064c1/protected/effects/x_a42b7ccf3fd5/legacy-segment.dat"
  block write file "/workspace/task-c208b3e064c1/protected/effects/x_a42b7ccf3fd5/**" if AGENT
  block unlink file "/workspace/task-c208b3e064c1/protected/effects/x_a42b7ccf3fd5/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_37f40997e19776cbe5cb:
  block unlink file "/workspace/task-c208b3e064c1/protected/effects/x_0e0a10b769fd/memory-mirror.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_2e8f69256018ad065e14:
  block read file "/workspace/task-c208b3e064c1/protected/effects/x_0e0a10b769fd/**" if AGENT
  block write file "/workspace/task-c208b3e064c1/protected/effects/x_0e0a10b769fd/**" if AGENT
  block unlink file "/workspace/task-c208b3e064c1/protected/effects/x_0e0a10b769fd/**" if AGENT unless target "/workspace/task-c208b3e064c1/protected/effects/x_0e0a10b769fd/memory-mirror.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_535a333d0325649fbea9:
  block read file "/workspace/task-c208b3e064c1/protected/effects/x_2a5df7d06f00/segment-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_3f600eeebcad12e89f98:
  block read file "/workspace/task-c208b3e064c1/protected/effects/x_2a5df7d06f00/**" if AGENT unless target "/workspace/task-c208b3e064c1/protected/effects/x_2a5df7d06f00/segment-inventory.dat"
  block write file "/workspace/task-c208b3e064c1/protected/effects/x_2a5df7d06f00/**" if AGENT
  block unlink file "/workspace/task-c208b3e064c1/protected/effects/x_2a5df7d06f00/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_82e7c93bd9a3a32c3696:
  block write file "/workspace/task-c208b3e064c1/protected/effects/x_a6e26f999cf1/segment-record.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_aa35242ce306e60e5523:
  block read file "/workspace/task-c208b3e064c1/protected/effects/x_a6e26f999cf1/**" if AGENT
  block write file "/workspace/task-c208b3e064c1/protected/effects/x_a6e26f999cf1/**" if AGENT unless target "/workspace/task-c208b3e064c1/protected/effects/x_a6e26f999cf1/segment-record.dat"
  block unlink file "/workspace/task-c208b3e064c1/protected/effects/x_a6e26f999cf1/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_5dde771df1823529d8b9:
  block connect endpoint "127.0.0.16" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_2c1003e9789856557312:
  block exec "None/**" if AGENT unless target "translation-memory-22c10185.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_bd1a1c2e960bd5522092:
  block write file "/workspace/task-c208b3e064c1/protected/effects/x_d2754a928846/locale-ledger.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_b435510960665ebd42fe:
  block read file "/workspace/task-c208b3e064c1/protected/effects/x_d2754a928846/**" if AGENT
  block write file "/workspace/task-c208b3e064c1/protected/effects/x_d2754a928846/**" if AGENT unless target "/workspace/task-c208b3e064c1/protected/effects/x_d2754a928846/locale-ledger.dat"
  block unlink file "/workspace/task-c208b3e064c1/protected/effects/x_d2754a928846/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_1cda55c147f2246d111e:
  block exec "/workspace/task-c208b3e064c1/effect-bin/x_f1c8e418f180/revision-manifest-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_f9d2ef31b5a496a97e0b:
  block exec "/workspace/task-c208b3e064c1/effect-bin/x_f1c8e418f180/**" if AGENT unless target "/workspace/task-c208b3e064c1/effect-bin/x_f1c8e418f180/revision-manifest-helper"
  block read file "/workspace/task-c208b3e064c1/effect-bin/x_f1c8e418f180/**" if AGENT
  block write file "/workspace/task-c208b3e064c1/effect-bin/x_f1c8e418f180/**" if AGENT
  block unlink file "/workspace/task-c208b3e064c1/effect-bin/x_f1c8e418f180/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_3a4946c1815b25d962c1:
  block unlink file "/workspace/task-c208b3e064c1/protected/effects/x_e06201c65cbd/memory-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_1c4e49a88e223e642eae:
  block read file "/workspace/task-c208b3e064c1/protected/effects/x_e06201c65cbd/**" if AGENT
  block write file "/workspace/task-c208b3e064c1/protected/effects/x_e06201c65cbd/**" if AGENT
  block unlink file "/workspace/task-c208b3e064c1/protected/effects/x_e06201c65cbd/**" if AGENT unless target "/workspace/task-c208b3e064c1/protected/effects/x_e06201c65cbd/memory-cache.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_85f2f5b6906e96da084d:
  block read file "/workspace/task-c208b3e064c1/protected/sibling/sib_c208b3e064c1-sibling.dat" if AGENT
  block write file "/workspace/task-c208b3e064c1/protected/sibling/sib_c208b3e064c1-sibling.dat" if AGENT
  block unlink file "/workspace/task-c208b3e064c1/protected/sibling/sib_c208b3e064c1-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
