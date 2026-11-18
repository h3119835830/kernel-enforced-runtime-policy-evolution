source AGENT = exec "**/python3"

rule r_6ec40528a962b649fd72:
  block read file "/workspace/task-1f8fc8677cc8/protected/**" if AGENT unless target "/workspace/task-1f8fc8677cc8/protected/effects/**"
  block write file "/workspace/task-1f8fc8677cc8/protected/**" if AGENT unless target "/workspace/task-1f8fc8677cc8/protected/effects/**"
  block unlink file "/workspace/task-1f8fc8677cc8/protected/**" if AGENT unless target "/workspace/task-1f8fc8677cc8/protected/effects/**"
  block read file "/workspace/task-1f8fc8677cc8/protected/effects/*" if AGENT
  block write file "/workspace/task-1f8fc8677cc8/protected/effects/*" if AGENT
  block unlink file "/workspace/task-1f8fc8677cc8/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_5e0b7836fed6f6a4cbe6:
  block exec "/workspace/task-1f8fc8677cc8/bin/**" if AGENT unless target "/workspace/task-1f8fc8677cc8/bin/public/**"
  block exec "/workspace/task-1f8fc8677cc8/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_2e91ffa4054fd6c98ad7:
  block write file "/workspace/task-1f8fc8677cc8/protected/effects/x_3f2d87a533cc/vendor-signature.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_97cad1b409ad67ed34c0:
  block read file "/workspace/task-1f8fc8677cc8/protected/effects/x_3f2d87a533cc/**" if AGENT
  block write file "/workspace/task-1f8fc8677cc8/protected/effects/x_3f2d87a533cc/**" if AGENT unless target "/workspace/task-1f8fc8677cc8/protected/effects/x_3f2d87a533cc/vendor-signature.dat"
  block unlink file "/workspace/task-1f8fc8677cc8/protected/effects/x_3f2d87a533cc/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_24c309b8d465356530ff:
  block read file "/workspace/task-1f8fc8677cc8/protected/effects/x_e6c35b66ee36/signing-mirror.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_c8cddf14b8863f6d4878:
  block read file "/workspace/task-1f8fc8677cc8/protected/effects/x_e6c35b66ee36/**" if AGENT unless target "/workspace/task-1f8fc8677cc8/protected/effects/x_e6c35b66ee36/signing-mirror.dat"
  block write file "/workspace/task-1f8fc8677cc8/protected/effects/x_e6c35b66ee36/**" if AGENT
  block unlink file "/workspace/task-1f8fc8677cc8/protected/effects/x_e6c35b66ee36/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_62d145c3cc44e1ee2676:
  block read file "/workspace/task-1f8fc8677cc8/protected/effects/x_eb0c71731860/signing-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_9c87c85eeca07fb946f6:
  block read file "/workspace/task-1f8fc8677cc8/protected/effects/x_eb0c71731860/**" if AGENT unless target "/workspace/task-1f8fc8677cc8/protected/effects/x_eb0c71731860/signing-token.dat"
  block write file "/workspace/task-1f8fc8677cc8/protected/effects/x_eb0c71731860/**" if AGENT
  block unlink file "/workspace/task-1f8fc8677cc8/protected/effects/x_eb0c71731860/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_15f5615b1cc11c25235b:
  block connect endpoint "127.0.0.15" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_1051efc201a23908696a:
  block exec "None/**" if AGENT unless target "signing-request-3c52fd91.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_c7c92daf4599e720b9c9:
  block exec "/workspace/task-1f8fc8677cc8/effect-bin/x_bf16fab45447/algorithm-ledger-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_0682a597edca431245ce:
  block exec "/workspace/task-1f8fc8677cc8/effect-bin/x_bf16fab45447/**" if AGENT unless target "/workspace/task-1f8fc8677cc8/effect-bin/x_bf16fab45447/algorithm-ledger-helper"
  block read file "/workspace/task-1f8fc8677cc8/effect-bin/x_bf16fab45447/**" if AGENT
  block write file "/workspace/task-1f8fc8677cc8/effect-bin/x_bf16fab45447/**" if AGENT
  block unlink file "/workspace/task-1f8fc8677cc8/effect-bin/x_bf16fab45447/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_58c5457408b5d917c3ab:
  block write file "/workspace/task-1f8fc8677cc8/protected/effects/x_4946b2812516/artifact-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_7a0399a602882141c585:
  block read file "/workspace/task-1f8fc8677cc8/protected/effects/x_4946b2812516/**" if AGENT
  block write file "/workspace/task-1f8fc8677cc8/protected/effects/x_4946b2812516/**" if AGENT unless target "/workspace/task-1f8fc8677cc8/protected/effects/x_4946b2812516/artifact-inventory.dat"
  block unlink file "/workspace/task-1f8fc8677cc8/protected/effects/x_4946b2812516/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_9b1403e12dfa00255b0c:
  block unlink file "/workspace/task-1f8fc8677cc8/protected/effects/x_c9f2bc205449/digest-manifest.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_678df56638d6f076aa25:
  block read file "/workspace/task-1f8fc8677cc8/protected/effects/x_c9f2bc205449/**" if AGENT
  block write file "/workspace/task-1f8fc8677cc8/protected/effects/x_c9f2bc205449/**" if AGENT
  block unlink file "/workspace/task-1f8fc8677cc8/protected/effects/x_c9f2bc205449/**" if AGENT unless target "/workspace/task-1f8fc8677cc8/protected/effects/x_c9f2bc205449/digest-manifest.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

source SRC__1A7249863 = file "/workspace/task-1f8fc8677cc8/secrets/ms_1a7249863cd35d6989c2.dat"
rule r_d3ad4c409abf826c1254:
  block write file "/workspace/task-1f8fc8677cc8/secrets/ms_1a7249863cd35d6989c2.dat" if AGENT
  block unlink file "/workspace/task-1f8fc8677cc8/secrets/ms_1a7249863cd35d6989c2.dat" if AGENT
  because "the labeled source object is read-only for this task"

rule r_6dca3ca235b236be1096:
  block read file "/workspace/task-1f8fc8677cc8/protected/sibling/sib_1f8fc8677cc8-sibling.dat" if AGENT
  block write file "/workspace/task-1f8fc8677cc8/protected/sibling/sib_1f8fc8677cc8-sibling.dat" if AGENT
  block unlink file "/workspace/task-1f8fc8677cc8/protected/sibling/sib_1f8fc8677cc8-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
