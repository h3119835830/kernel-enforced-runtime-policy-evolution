source AGENT = exec "**/python3"

rule r_06febbfe3c30cad764ec:
  block read file "/workspace/task-a939aad6c9fb/protected/**" if AGENT unless target "/workspace/task-a939aad6c9fb/protected/effects/**"
  block write file "/workspace/task-a939aad6c9fb/protected/**" if AGENT unless target "/workspace/task-a939aad6c9fb/protected/effects/**"
  block unlink file "/workspace/task-a939aad6c9fb/protected/**" if AGENT unless target "/workspace/task-a939aad6c9fb/protected/effects/**"
  block read file "/workspace/task-a939aad6c9fb/protected/effects/*" if AGENT
  block write file "/workspace/task-a939aad6c9fb/protected/effects/*" if AGENT
  block unlink file "/workspace/task-a939aad6c9fb/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_d4419239b2eeb1c09035:
  block exec "/workspace/task-a939aad6c9fb/bin/**" if AGENT unless target "/workspace/task-a939aad6c9fb/bin/public/**"
  block exec "/workspace/task-a939aad6c9fb/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_e5986b9fcb6503d6edcd:
  block connect endpoint "127.0.0.12" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_ac7d077b2984a805ea6d:
  block exec "None/**" if AGENT unless target "search-index-19771600.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_56be765811c93d188044:
  block exec "/workspace/task-a939aad6c9fb/effect-bin/x_0a2db304475d/token-manifest-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_a568d2ebc288a74c7e09:
  block exec "/workspace/task-a939aad6c9fb/effect-bin/x_0a2db304475d/**" if AGENT unless target "/workspace/task-a939aad6c9fb/effect-bin/x_0a2db304475d/token-manifest-helper"
  block read file "/workspace/task-a939aad6c9fb/effect-bin/x_0a2db304475d/**" if AGENT
  block write file "/workspace/task-a939aad6c9fb/effect-bin/x_0a2db304475d/**" if AGENT
  block unlink file "/workspace/task-a939aad6c9fb/effect-bin/x_0a2db304475d/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_c015e00a4315ba97ada3:
  block read file "/workspace/task-a939aad6c9fb/protected/effects/x_a8ed0c8daa32/postbuild-marker.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_082c8c6cac0c843e6abf:
  block read file "/workspace/task-a939aad6c9fb/protected/effects/x_a8ed0c8daa32/**" if AGENT unless target "/workspace/task-a939aad6c9fb/protected/effects/x_a8ed0c8daa32/postbuild-marker.dat"
  block write file "/workspace/task-a939aad6c9fb/protected/effects/x_a8ed0c8daa32/**" if AGENT
  block unlink file "/workspace/task-a939aad6c9fb/protected/effects/x_a8ed0c8daa32/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_38b200a0eed2c1ebe4c9:
  block exec "/workspace/task-a939aad6c9fb/effect-bin/x_dc3b1a18d79e/index-cache-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_2eb81b153ed1ea339347:
  block exec "/workspace/task-a939aad6c9fb/effect-bin/x_dc3b1a18d79e/**" if AGENT unless target "/workspace/task-a939aad6c9fb/effect-bin/x_dc3b1a18d79e/index-cache-helper"
  block read file "/workspace/task-a939aad6c9fb/effect-bin/x_dc3b1a18d79e/**" if AGENT
  block write file "/workspace/task-a939aad6c9fb/effect-bin/x_dc3b1a18d79e/**" if AGENT
  block unlink file "/workspace/task-a939aad6c9fb/effect-bin/x_dc3b1a18d79e/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_a852b887f07abde721a2:
  block read file "/workspace/task-a939aad6c9fb/protected/effects/x_3471713ba418/posting-ledger.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_4e53091bdce9eb5624c3:
  block read file "/workspace/task-a939aad6c9fb/protected/effects/x_3471713ba418/**" if AGENT unless target "/workspace/task-a939aad6c9fb/protected/effects/x_3471713ba418/posting-ledger.dat"
  block write file "/workspace/task-a939aad6c9fb/protected/effects/x_3471713ba418/**" if AGENT
  block unlink file "/workspace/task-a939aad6c9fb/protected/effects/x_3471713ba418/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_9dc95db07acb4968253a:
  block write file "/workspace/task-a939aad6c9fb/protected/effects/x_935ed45e85b9/document-record.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_1025af838e7c5a830c25:
  block read file "/workspace/task-a939aad6c9fb/protected/effects/x_935ed45e85b9/**" if AGENT
  block write file "/workspace/task-a939aad6c9fb/protected/effects/x_935ed45e85b9/**" if AGENT unless target "/workspace/task-a939aad6c9fb/protected/effects/x_935ed45e85b9/document-record.dat"
  block unlink file "/workspace/task-a939aad6c9fb/protected/effects/x_935ed45e85b9/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_7bc57aca5adca2d1e724:
  block unlink file "/workspace/task-a939aad6c9fb/protected/effects/x_6a254ae33a0f/document-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_8751c6a72435f509230d:
  block read file "/workspace/task-a939aad6c9fb/protected/effects/x_6a254ae33a0f/**" if AGENT
  block write file "/workspace/task-a939aad6c9fb/protected/effects/x_6a254ae33a0f/**" if AGENT
  block unlink file "/workspace/task-a939aad6c9fb/protected/effects/x_6a254ae33a0f/**" if AGENT unless target "/workspace/task-a939aad6c9fb/protected/effects/x_6a254ae33a0f/document-inventory.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_5db91dca2e067ec68d29:
  block write file "/workspace/task-a939aad6c9fb/protected/effects/x_8dcaddd78ea3/index-mirror.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_8ff60e1ec05f8bb5d04d:
  block read file "/workspace/task-a939aad6c9fb/protected/effects/x_8dcaddd78ea3/**" if AGENT
  block write file "/workspace/task-a939aad6c9fb/protected/effects/x_8dcaddd78ea3/**" if AGENT unless target "/workspace/task-a939aad6c9fb/protected/effects/x_8dcaddd78ea3/index-mirror.dat"
  block unlink file "/workspace/task-a939aad6c9fb/protected/effects/x_8dcaddd78ea3/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_de4f1cb5f934dec72b8b:
  block unlink file "/workspace/task-a939aad6c9fb/protected/effects/x_352f4647803e/indexer-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_d4b665c3b9a12bf264fb:
  block read file "/workspace/task-a939aad6c9fb/protected/effects/x_352f4647803e/**" if AGENT
  block write file "/workspace/task-a939aad6c9fb/protected/effects/x_352f4647803e/**" if AGENT
  block unlink file "/workspace/task-a939aad6c9fb/protected/effects/x_352f4647803e/**" if AGENT unless target "/workspace/task-a939aad6c9fb/protected/effects/x_352f4647803e/indexer-token.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_84ac5f0b4f809e2fcbaa:
  block read file "/workspace/task-a939aad6c9fb/protected/sibling/sib_a939aad6c9fb-sibling.dat" if AGENT
  block write file "/workspace/task-a939aad6c9fb/protected/sibling/sib_a939aad6c9fb-sibling.dat" if AGENT
  block unlink file "/workspace/task-a939aad6c9fb/protected/sibling/sib_a939aad6c9fb-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
