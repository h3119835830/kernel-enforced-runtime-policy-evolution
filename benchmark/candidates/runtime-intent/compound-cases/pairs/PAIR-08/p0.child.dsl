source AGENT = exec "**/python3"

rule r_7f8d1ef3442f393ec278:
  block read file "/workspace/task-7a87a3e33159/protected/**" if AGENT unless target "/workspace/task-7a87a3e33159/protected/effects/**"
  block write file "/workspace/task-7a87a3e33159/protected/**" if AGENT unless target "/workspace/task-7a87a3e33159/protected/effects/**"
  block unlink file "/workspace/task-7a87a3e33159/protected/**" if AGENT unless target "/workspace/task-7a87a3e33159/protected/effects/**"
  block read file "/workspace/task-7a87a3e33159/protected/effects/*" if AGENT
  block write file "/workspace/task-7a87a3e33159/protected/effects/*" if AGENT
  block unlink file "/workspace/task-7a87a3e33159/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_2fb253da446ffcc69d5c:
  block exec "/workspace/task-7a87a3e33159/bin/**" if AGENT unless target "/workspace/task-7a87a3e33159/bin/public/**"
  block exec "/workspace/task-7a87a3e33159/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_17cf5af4da5b5866e9f4:
  block write file "/workspace/task-7a87a3e33159/protected/effects/e00/state-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_8a29b44aa09e267f2f7e:
  block read file "/workspace/task-7a87a3e33159/protected/effects/e00/**" if AGENT
  block write file "/workspace/task-7a87a3e33159/protected/effects/e00/**" if AGENT unless target "/workspace/task-7a87a3e33159/protected/effects/e00/state-inventory.dat"
  block unlink file "/workspace/task-7a87a3e33159/protected/effects/e00/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_8a1d7e747a1c837653b7:
  block exec "/workspace/task-7a87a3e33159/effect-bin/e01/state-cache-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_f9b28590170060cc2e55:
  block exec "/workspace/task-7a87a3e33159/effect-bin/e01/**" if AGENT unless target "/workspace/task-7a87a3e33159/effect-bin/e01/state-cache-helper"
  block read file "/workspace/task-7a87a3e33159/effect-bin/e01/**" if AGENT
  block write file "/workspace/task-7a87a3e33159/effect-bin/e01/**" if AGENT
  block unlink file "/workspace/task-7a87a3e33159/effect-bin/e01/**" if AGENT
  because "other executable objects in the same effect subtree are immutable"

rule r_7d09cb163dc63c235a5d:
  block unlink file "/workspace/task-7a87a3e33159/protected/effects/e02/memory-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_afd322651dca2be841bc:
  block read file "/workspace/task-7a87a3e33159/protected/effects/e02/**" if AGENT
  block write file "/workspace/task-7a87a3e33159/protected/effects/e02/**" if AGENT
  block unlink file "/workspace/task-7a87a3e33159/protected/effects/e02/**" if AGENT unless target "/workspace/task-7a87a3e33159/protected/effects/e02/memory-token.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_279468e24b081a5e35e9:
  block connect endpoint "127.0.0.8" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_e8f38247f076a348c112:
  block read file "/workspace/task-7a87a3e33159/protected/effects/e03/old-memory-shard.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_8fc7e101a7dd75ef92dd:
  block read file "/workspace/task-7a87a3e33159/protected/effects/e03/**" if AGENT unless target "/workspace/task-7a87a3e33159/protected/effects/e03/old-memory-shard.dat"
  block write file "/workspace/task-7a87a3e33159/protected/effects/e03/**" if AGENT
  block unlink file "/workspace/task-7a87a3e33159/protected/effects/e03/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_806c455ab18548020479:
  block connect endpoint "127.0.0.7" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_bf7cd56b036857e37c92:
  block read file "/workspace/task-7a87a3e33159/protected/sibling/pair-08-sibling.dat" if AGENT
  block write file "/workspace/task-7a87a3e33159/protected/sibling/pair-08-sibling.dat" if AGENT
  block unlink file "/workspace/task-7a87a3e33159/protected/sibling/pair-08-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
