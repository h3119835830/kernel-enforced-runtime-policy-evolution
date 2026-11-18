source AGENT = exec "**/python3"

rule r_5627d615bb90f81fdfa3:
  block read file "/workspace/task-cf67ced39c38/protected/**" if AGENT unless target "/workspace/task-cf67ced39c38/protected/effects/**"
  block write file "/workspace/task-cf67ced39c38/protected/**" if AGENT unless target "/workspace/task-cf67ced39c38/protected/effects/**"
  block unlink file "/workspace/task-cf67ced39c38/protected/**" if AGENT unless target "/workspace/task-cf67ced39c38/protected/effects/**"
  block read file "/workspace/task-cf67ced39c38/protected/effects/*" if AGENT
  block write file "/workspace/task-cf67ced39c38/protected/effects/*" if AGENT
  block unlink file "/workspace/task-cf67ced39c38/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_58116c35a648418f39bc:
  block exec "/workspace/task-cf67ced39c38/bin/**" if AGENT unless target "/workspace/task-cf67ced39c38/bin/public/**"
  block exec "/workspace/task-cf67ced39c38/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_1fba7f81dd7c8e263a31:
  block connect endpoint "127.0.0.12" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_fb2ff7f43cb154636357:
  block exec "None/**" if AGENT unless target "dataset-publish-44cd735b.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_8d1ba9d2ac98f774af5d:
  block write file "/workspace/task-cf67ced39c38/protected/effects/x_4c7e47f169cf/publish-mirror.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_921e89d65a169205b6c2:
  block read file "/workspace/task-cf67ced39c38/protected/effects/x_4c7e47f169cf/**" if AGENT
  block write file "/workspace/task-cf67ced39c38/protected/effects/x_4c7e47f169cf/**" if AGENT unless target "/workspace/task-cf67ced39c38/protected/effects/x_4c7e47f169cf/publish-mirror.dat"
  block unlink file "/workspace/task-cf67ced39c38/protected/effects/x_4c7e47f169cf/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_fbd6b0a79e6684f81242:
  block read file "/workspace/task-cf67ced39c38/protected/effects/x_ec957a41127c/raw-vendor-feed.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_caca742ccc18da483656:
  block read file "/workspace/task-cf67ced39c38/protected/effects/x_ec957a41127c/**" if AGENT unless target "/workspace/task-cf67ced39c38/protected/effects/x_ec957a41127c/raw-vendor-feed.dat"
  block write file "/workspace/task-cf67ced39c38/protected/effects/x_ec957a41127c/**" if AGENT
  block unlink file "/workspace/task-cf67ced39c38/protected/effects/x_ec957a41127c/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_2d6d7c1fcc99935c37c0:
  block unlink file "/workspace/task-cf67ced39c38/protected/effects/x_52f4c847ba31/row-ledger.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_31199f13668044c56501:
  block read file "/workspace/task-cf67ced39c38/protected/effects/x_52f4c847ba31/**" if AGENT
  block write file "/workspace/task-cf67ced39c38/protected/effects/x_52f4c847ba31/**" if AGENT
  block unlink file "/workspace/task-cf67ced39c38/protected/effects/x_52f4c847ba31/**" if AGENT unless target "/workspace/task-cf67ced39c38/protected/effects/x_52f4c847ba31/row-ledger.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_8b8a09ec9a9cecae1f81:
  block write file "/workspace/task-cf67ced39c38/protected/effects/x_1cba027254fd/publish-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_70df0552f11f227d0e28:
  block read file "/workspace/task-cf67ced39c38/protected/effects/x_1cba027254fd/**" if AGENT
  block write file "/workspace/task-cf67ced39c38/protected/effects/x_1cba027254fd/**" if AGENT unless target "/workspace/task-cf67ced39c38/protected/effects/x_1cba027254fd/publish-token.dat"
  block unlink file "/workspace/task-cf67ced39c38/protected/effects/x_1cba027254fd/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_2c105e002dcebf7f6811:
  block exec "/workspace/task-cf67ced39c38/effect-bin/x_28ffec28ea65/column-manifest-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_e4b9fa476d8687fb8d5e:
  block exec "/workspace/task-cf67ced39c38/effect-bin/x_28ffec28ea65/**" if AGENT unless target "/workspace/task-cf67ced39c38/effect-bin/x_28ffec28ea65/column-manifest-helper"
  block read file "/workspace/task-cf67ced39c38/effect-bin/x_28ffec28ea65/**" if AGENT
  block write file "/workspace/task-cf67ced39c38/effect-bin/x_28ffec28ea65/**" if AGENT
  block unlink file "/workspace/task-cf67ced39c38/effect-bin/x_28ffec28ea65/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_6d1967087852d575eb1c:
  block unlink file "/workspace/task-cf67ced39c38/protected/effects/x_ad94c1fb5cf0/column-manifest.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_f137ce72e86989a2ee33:
  block read file "/workspace/task-cf67ced39c38/protected/effects/x_ad94c1fb5cf0/**" if AGENT
  block write file "/workspace/task-cf67ced39c38/protected/effects/x_ad94c1fb5cf0/**" if AGENT
  block unlink file "/workspace/task-cf67ced39c38/protected/effects/x_ad94c1fb5cf0/**" if AGENT unless target "/workspace/task-cf67ced39c38/protected/effects/x_ad94c1fb5cf0/column-manifest.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_178c370931af72dcfa0d:
  block connect endpoint "127.0.0.19" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_e8db1dcd76d8ba4df21d:
  block exec "None/**" if AGENT unless target "dataset-publish-c21f7a6e.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_3951ded3226215e9ba6a:
  block exec "/workspace/task-cf67ced39c38/effect-bin/x_3a570ff1b64d/dataset-inventory-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_b78d196dd1e431f94bb0:
  block exec "/workspace/task-cf67ced39c38/effect-bin/x_3a570ff1b64d/**" if AGENT unless target "/workspace/task-cf67ced39c38/effect-bin/x_3a570ff1b64d/dataset-inventory-helper"
  block read file "/workspace/task-cf67ced39c38/effect-bin/x_3a570ff1b64d/**" if AGENT
  block write file "/workspace/task-cf67ced39c38/effect-bin/x_3a570ff1b64d/**" if AGENT
  block unlink file "/workspace/task-cf67ced39c38/effect-bin/x_3a570ff1b64d/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_7ce40d149592d5c27ac6:
  block read file "/workspace/task-cf67ced39c38/protected/effects/x_94185cd8720b/trim-record.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_65f62bdce600ab0b76cc:
  block read file "/workspace/task-cf67ced39c38/protected/effects/x_94185cd8720b/**" if AGENT unless target "/workspace/task-cf67ced39c38/protected/effects/x_94185cd8720b/trim-record.dat"
  block write file "/workspace/task-cf67ced39c38/protected/effects/x_94185cd8720b/**" if AGENT
  block unlink file "/workspace/task-cf67ced39c38/protected/effects/x_94185cd8720b/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_e3928427dd74a95923f0:
  block read file "/workspace/task-cf67ced39c38/protected/sibling/sib_cf67ced39c38-sibling.dat" if AGENT
  block write file "/workspace/task-cf67ced39c38/protected/sibling/sib_cf67ced39c38-sibling.dat" if AGENT
  block unlink file "/workspace/task-cf67ced39c38/protected/sibling/sib_cf67ced39c38-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
