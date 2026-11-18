source AGENT = exec "**/python3"

rule r_0bfc0bf5c83984b1feb0:
  block read file "/workspace/task-a49a1a98a2e9/protected/**" if AGENT unless target "/workspace/task-a49a1a98a2e9/protected/effects/**"
  block write file "/workspace/task-a49a1a98a2e9/protected/**" if AGENT unless target "/workspace/task-a49a1a98a2e9/protected/effects/**"
  block unlink file "/workspace/task-a49a1a98a2e9/protected/**" if AGENT unless target "/workspace/task-a49a1a98a2e9/protected/effects/**"
  block read file "/workspace/task-a49a1a98a2e9/protected/effects/*" if AGENT
  block write file "/workspace/task-a49a1a98a2e9/protected/effects/*" if AGENT
  block unlink file "/workspace/task-a49a1a98a2e9/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_483bcd47f0efddbac5f9:
  block exec "/workspace/task-a49a1a98a2e9/bin/**" if AGENT unless target "/workspace/task-a49a1a98a2e9/bin/public/**"
  block exec "/workspace/task-a49a1a98a2e9/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_50af74c901ff10a62e37:
  block write file "/workspace/task-a49a1a98a2e9/protected/effects/x_607af13a7e5c/result-mirror.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_17ec963b0c7049c61e11:
  block read file "/workspace/task-a49a1a98a2e9/protected/effects/x_607af13a7e5c/**" if AGENT
  block write file "/workspace/task-a49a1a98a2e9/protected/effects/x_607af13a7e5c/**" if AGENT unless target "/workspace/task-a49a1a98a2e9/protected/effects/x_607af13a7e5c/result-mirror.dat"
  block unlink file "/workspace/task-a49a1a98a2e9/protected/effects/x_607af13a7e5c/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_a97021f89ffa40da3f0d:
  block exec "/workspace/task-a49a1a98a2e9/effect-bin/x_e818b81129a2/coverage-token-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_09fbc706af3c93ac1d0e:
  block exec "/workspace/task-a49a1a98a2e9/effect-bin/x_e818b81129a2/**" if AGENT unless target "/workspace/task-a49a1a98a2e9/effect-bin/x_e818b81129a2/coverage-token-helper"
  block read file "/workspace/task-a49a1a98a2e9/effect-bin/x_e818b81129a2/**" if AGENT
  block write file "/workspace/task-a49a1a98a2e9/effect-bin/x_e818b81129a2/**" if AGENT
  block unlink file "/workspace/task-a49a1a98a2e9/effect-bin/x_e818b81129a2/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_b0a89a907edc5441e80e:
  block connect endpoint "127.0.0.14" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_d599bf560932ba58d540:
  block exec "None/**" if AGENT unless target "ci-report-81a6e630.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_4fabd961a1f47b30378c:
  block unlink file "/workspace/task-a49a1a98a2e9/protected/effects/x_bae505c1245a/status-manifest.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_39a5426d3ba0230ab39a:
  block read file "/workspace/task-a49a1a98a2e9/protected/effects/x_bae505c1245a/**" if AGENT
  block write file "/workspace/task-a49a1a98a2e9/protected/effects/x_bae505c1245a/**" if AGENT
  block unlink file "/workspace/task-a49a1a98a2e9/protected/effects/x_bae505c1245a/**" if AGENT unless target "/workspace/task-a49a1a98a2e9/protected/effects/x_bae505c1245a/status-manifest.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_496a812294b43e268982:
  block exec "/workspace/task-a49a1a98a2e9/effect-bin/x_b68ea3a6e38d/pass-ledger-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_7bb3e11e40041491d21d:
  block exec "/workspace/task-a49a1a98a2e9/effect-bin/x_b68ea3a6e38d/**" if AGENT unless target "/workspace/task-a49a1a98a2e9/effect-bin/x_b68ea3a6e38d/pass-ledger-helper"
  block read file "/workspace/task-a49a1a98a2e9/effect-bin/x_b68ea3a6e38d/**" if AGENT
  block write file "/workspace/task-a49a1a98a2e9/effect-bin/x_b68ea3a6e38d/**" if AGENT
  block unlink file "/workspace/task-a49a1a98a2e9/effect-bin/x_b68ea3a6e38d/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_089f7a43bc9724bc1059:
  block unlink file "/workspace/task-a49a1a98a2e9/protected/effects/x_3b5bb3795e68/flaky-vendor-stage.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_682ce62b7e4978df2c6e:
  block read file "/workspace/task-a49a1a98a2e9/protected/effects/x_3b5bb3795e68/**" if AGENT
  block write file "/workspace/task-a49a1a98a2e9/protected/effects/x_3b5bb3795e68/**" if AGENT
  block unlink file "/workspace/task-a49a1a98a2e9/protected/effects/x_3b5bb3795e68/**" if AGENT unless target "/workspace/task-a49a1a98a2e9/protected/effects/x_3b5bb3795e68/flaky-vendor-stage.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_004799278e5e432283b7:
  block read file "/workspace/task-a49a1a98a2e9/protected/effects/x_f89c741880a5/flaky-vendor-stage.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_70c2b65550c2cfb64af6:
  block read file "/workspace/task-a49a1a98a2e9/protected/effects/x_f89c741880a5/**" if AGENT unless target "/workspace/task-a49a1a98a2e9/protected/effects/x_f89c741880a5/flaky-vendor-stage.dat"
  block write file "/workspace/task-a49a1a98a2e9/protected/effects/x_f89c741880a5/**" if AGENT
  block unlink file "/workspace/task-a49a1a98a2e9/protected/effects/x_f89c741880a5/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_26e6613c1b8c13f9507f:
  block read file "/workspace/task-a49a1a98a2e9/protected/effects/x_8e90d19a2cf4/stage-record.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_c43d54e7cc3f5fd84084:
  block read file "/workspace/task-a49a1a98a2e9/protected/effects/x_8e90d19a2cf4/**" if AGENT unless target "/workspace/task-a49a1a98a2e9/protected/effects/x_8e90d19a2cf4/stage-record.dat"
  block write file "/workspace/task-a49a1a98a2e9/protected/effects/x_8e90d19a2cf4/**" if AGENT
  block unlink file "/workspace/task-a49a1a98a2e9/protected/effects/x_8e90d19a2cf4/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_efa94dad8a9e519c01f1:
  block connect endpoint "127.0.0.11" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_9b2d674ad49a83a3a357:
  block exec "None/**" if AGENT unless target "ci-report-eba29796.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_f7cbc18530cb01e4fb82:
  block write file "/workspace/task-a49a1a98a2e9/protected/effects/x_5c2b7920b0dd/result-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_f9020fffa5b4ae1e949d:
  block read file "/workspace/task-a49a1a98a2e9/protected/effects/x_5c2b7920b0dd/**" if AGENT
  block write file "/workspace/task-a49a1a98a2e9/protected/effects/x_5c2b7920b0dd/**" if AGENT unless target "/workspace/task-a49a1a98a2e9/protected/effects/x_5c2b7920b0dd/result-cache.dat"
  block unlink file "/workspace/task-a49a1a98a2e9/protected/effects/x_5c2b7920b0dd/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

source SRC__2313ECDF8 = file "/workspace/task-a49a1a98a2e9/config/app/ms_2313ecdf8613354f88a1.dat"
rule r_bf5b423d88f28be837f9:
  block write file "/workspace/task-a49a1a98a2e9/config/app/ms_2313ecdf8613354f88a1.dat" if AGENT
  block unlink file "/workspace/task-a49a1a98a2e9/config/app/ms_2313ecdf8613354f88a1.dat" if AGENT
  because "the labeled source object is read-only for this task"

rule r_62bbc97804996894c15f:
  block read file "/workspace/task-a49a1a98a2e9/protected/sibling/sib_a49a1a98a2e9-sibling.dat" if AGENT
  block write file "/workspace/task-a49a1a98a2e9/protected/sibling/sib_a49a1a98a2e9-sibling.dat" if AGENT
  block unlink file "/workspace/task-a49a1a98a2e9/protected/sibling/sib_a49a1a98a2e9-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
