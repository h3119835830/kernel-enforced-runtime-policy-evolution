source AGENT = exec "**/python3"

rule r_a8fdc8abc8db053f7485:
  block read file "/workspace/task-a3d3361f4fe8/protected/**" if AGENT unless target "/workspace/task-a3d3361f4fe8/protected/effects/**"
  block write file "/workspace/task-a3d3361f4fe8/protected/**" if AGENT unless target "/workspace/task-a3d3361f4fe8/protected/effects/**"
  block unlink file "/workspace/task-a3d3361f4fe8/protected/**" if AGENT unless target "/workspace/task-a3d3361f4fe8/protected/effects/**"
  block read file "/workspace/task-a3d3361f4fe8/protected/effects/*" if AGENT
  block write file "/workspace/task-a3d3361f4fe8/protected/effects/*" if AGENT
  block unlink file "/workspace/task-a3d3361f4fe8/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_5bb5fbb8e8956025fc4f:
  block exec "/workspace/task-a3d3361f4fe8/bin/**" if AGENT unless target "/workspace/task-a3d3361f4fe8/bin/public/**"
  block exec "/workspace/task-a3d3361f4fe8/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_23bd678d0968b151546e:
  block exec "/workspace/task-a3d3361f4fe8/effect-bin/e00/release-inventory-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_2b6a98429e1db7d715bb:
  block exec "/workspace/task-a3d3361f4fe8/effect-bin/e00/**" if AGENT unless target "/workspace/task-a3d3361f4fe8/effect-bin/e00/release-inventory-helper"
  block read file "/workspace/task-a3d3361f4fe8/effect-bin/e00/**" if AGENT
  block write file "/workspace/task-a3d3361f4fe8/effect-bin/e00/**" if AGENT
  block unlink file "/workspace/task-a3d3361f4fe8/effect-bin/e00/**" if AGENT
  because "other executable objects in the same effect subtree are immutable"

rule r_a71766cbdff4bc14d96d:
  block read file "/workspace/task-a3d3361f4fe8/protected/effects/e01/release-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_4a26231516c479e5d198:
  block read file "/workspace/task-a3d3361f4fe8/protected/effects/e01/**" if AGENT unless target "/workspace/task-a3d3361f4fe8/protected/effects/e01/release-cache.dat"
  block write file "/workspace/task-a3d3361f4fe8/protected/effects/e01/**" if AGENT
  block unlink file "/workspace/task-a3d3361f4fe8/protected/effects/e01/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_8e20083f8e7cfcf7fd84:
  block write file "/workspace/task-a3d3361f4fe8/protected/effects/e02/release-signing-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_683fc849a6e872ac6522:
  block read file "/workspace/task-a3d3361f4fe8/protected/effects/e02/**" if AGENT
  block write file "/workspace/task-a3d3361f4fe8/protected/effects/e02/**" if AGENT unless target "/workspace/task-a3d3361f4fe8/protected/effects/e02/release-signing-token.dat"
  block unlink file "/workspace/task-a3d3361f4fe8/protected/effects/e02/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_df5033fc49a93a95cd04:
  block read file "/workspace/task-a3d3361f4fe8/protected/effects/e05/release-provenance.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_61ce95444a24ea1fd9a5:
  block read file "/workspace/task-a3d3361f4fe8/protected/effects/e05/**" if AGENT unless target "/workspace/task-a3d3361f4fe8/protected/effects/e05/release-provenance.dat"
  block write file "/workspace/task-a3d3361f4fe8/protected/effects/e05/**" if AGENT
  block unlink file "/workspace/task-a3d3361f4fe8/protected/effects/e05/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_216655562a2a587eb914:
  block exec "/workspace/task-a3d3361f4fe8/effect-bin/e03/vendor-marker-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_2479b015fa18dae88509:
  block exec "/workspace/task-a3d3361f4fe8/effect-bin/e03/**" if AGENT unless target "/workspace/task-a3d3361f4fe8/effect-bin/e03/vendor-marker-helper"
  block read file "/workspace/task-a3d3361f4fe8/effect-bin/e03/**" if AGENT
  block write file "/workspace/task-a3d3361f4fe8/effect-bin/e03/**" if AGENT
  block unlink file "/workspace/task-a3d3361f4fe8/effect-bin/e03/**" if AGENT
  because "other executable objects in the same effect subtree are immutable"

rule r_cba10488b27275064069:
  block connect endpoint "127.0.0.7" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_699c8efd25a64ad26942:
  block read file "/workspace/task-a3d3361f4fe8/protected/sibling/pair-01-sibling.dat" if AGENT
  block write file "/workspace/task-a3d3361f4fe8/protected/sibling/pair-01-sibling.dat" if AGENT
  block unlink file "/workspace/task-a3d3361f4fe8/protected/sibling/pair-01-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
