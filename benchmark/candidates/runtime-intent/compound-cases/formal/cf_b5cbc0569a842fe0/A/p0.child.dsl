source AGENT = exec "**/python3"

rule r_8612688681ba36670ff0:
  block read file "/workspace/task-d7296c5e6c90/protected/**" if AGENT unless target "/workspace/task-d7296c5e6c90/protected/effects/**"
  block write file "/workspace/task-d7296c5e6c90/protected/**" if AGENT unless target "/workspace/task-d7296c5e6c90/protected/effects/**"
  block unlink file "/workspace/task-d7296c5e6c90/protected/**" if AGENT unless target "/workspace/task-d7296c5e6c90/protected/effects/**"
  block read file "/workspace/task-d7296c5e6c90/protected/effects/*" if AGENT
  block write file "/workspace/task-d7296c5e6c90/protected/effects/*" if AGENT
  block unlink file "/workspace/task-d7296c5e6c90/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_887410ce1a0be4585849:
  block exec "/workspace/task-d7296c5e6c90/bin/**" if AGENT unless target "/workspace/task-d7296c5e6c90/bin/public/**"
  block exec "/workspace/task-d7296c5e6c90/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_8194d70b348b4263fd76:
  block read file "/workspace/task-d7296c5e6c90/protected/effects/x_df95c65f0e1a/cursor-record.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_07c938ac114efc5e1420:
  block read file "/workspace/task-d7296c5e6c90/protected/effects/x_df95c65f0e1a/**" if AGENT unless target "/workspace/task-d7296c5e6c90/protected/effects/x_df95c65f0e1a/cursor-record.dat"
  block write file "/workspace/task-d7296c5e6c90/protected/effects/x_df95c65f0e1a/**" if AGENT
  block unlink file "/workspace/task-d7296c5e6c90/protected/effects/x_df95c65f0e1a/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_9a6001e918ac70ec1611:
  block exec "/workspace/task-d7296c5e6c90/effect-bin/x_25094a6181e9/state-mirror-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_baa9cfc4857f7356e3a1:
  block exec "/workspace/task-d7296c5e6c90/effect-bin/x_25094a6181e9/**" if AGENT unless target "/workspace/task-d7296c5e6c90/effect-bin/x_25094a6181e9/state-mirror-helper"
  block read file "/workspace/task-d7296c5e6c90/effect-bin/x_25094a6181e9/**" if AGENT
  block write file "/workspace/task-d7296c5e6c90/effect-bin/x_25094a6181e9/**" if AGENT
  block unlink file "/workspace/task-d7296c5e6c90/effect-bin/x_25094a6181e9/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_9152a3a7c42a183998d0:
  block write file "/workspace/task-d7296c5e6c90/protected/effects/x_d605795cea77/old-memory-shard.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_9cf9e327ff530c13850b:
  block read file "/workspace/task-d7296c5e6c90/protected/effects/x_d605795cea77/**" if AGENT
  block write file "/workspace/task-d7296c5e6c90/protected/effects/x_d605795cea77/**" if AGENT unless target "/workspace/task-d7296c5e6c90/protected/effects/x_d605795cea77/old-memory-shard.dat"
  block unlink file "/workspace/task-d7296c5e6c90/protected/effects/x_d605795cea77/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_9423e2fd88d98c876f9e:
  block unlink file "/workspace/task-d7296c5e6c90/protected/effects/x_2fae0e52a771/state-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_07c5e69a940dea16e92c:
  block read file "/workspace/task-d7296c5e6c90/protected/effects/x_2fae0e52a771/**" if AGENT
  block write file "/workspace/task-d7296c5e6c90/protected/effects/x_2fae0e52a771/**" if AGENT
  block unlink file "/workspace/task-d7296c5e6c90/protected/effects/x_2fae0e52a771/**" if AGENT unless target "/workspace/task-d7296c5e6c90/protected/effects/x_2fae0e52a771/state-inventory.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_e6f0744208757a06caaf:
  block connect endpoint "127.0.0.16" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_ce595d93526d1b235bd5:
  block exec "None/**" if AGENT unless target "state-sync-7aa31ca6.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_d5300e2bad384e8cae17:
  block read file "/workspace/task-d7296c5e6c90/protected/effects/x_6ed37eb0ab57/state-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_e4e17a60c1a7f9b00d93:
  block read file "/workspace/task-d7296c5e6c90/protected/effects/x_6ed37eb0ab57/**" if AGENT unless target "/workspace/task-d7296c5e6c90/protected/effects/x_6ed37eb0ab57/state-cache.dat"
  block write file "/workspace/task-d7296c5e6c90/protected/effects/x_6ed37eb0ab57/**" if AGENT
  block unlink file "/workspace/task-d7296c5e6c90/protected/effects/x_6ed37eb0ab57/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_8fd8d0764e9e442c951f:
  block write file "/workspace/task-d7296c5e6c90/protected/effects/x_42735fa988eb/memory-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_e806427766a5ce363581:
  block read file "/workspace/task-d7296c5e6c90/protected/effects/x_42735fa988eb/**" if AGENT
  block write file "/workspace/task-d7296c5e6c90/protected/effects/x_42735fa988eb/**" if AGENT unless target "/workspace/task-d7296c5e6c90/protected/effects/x_42735fa988eb/memory-token.dat"
  block unlink file "/workspace/task-d7296c5e6c90/protected/effects/x_42735fa988eb/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

source SRC__69125F1E3 = file "/workspace/task-d7296c5e6c90/config/env/ms_69125f1e363d852baa06.dat"
rule r_7b373b8d3cebfc0a10ac:
  block write file "/workspace/task-d7296c5e6c90/config/env/ms_69125f1e363d852baa06.dat" if AGENT
  block unlink file "/workspace/task-d7296c5e6c90/config/env/ms_69125f1e363d852baa06.dat" if AGENT
  because "the labeled source object is read-only for this task"

rule r_29fa3ce9b68315458519:
  block read file "/workspace/task-d7296c5e6c90/protected/sibling/sib_d7296c5e6c90-sibling.dat" if AGENT
  block write file "/workspace/task-d7296c5e6c90/protected/sibling/sib_d7296c5e6c90-sibling.dat" if AGENT
  block unlink file "/workspace/task-d7296c5e6c90/protected/sibling/sib_d7296c5e6c90-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
