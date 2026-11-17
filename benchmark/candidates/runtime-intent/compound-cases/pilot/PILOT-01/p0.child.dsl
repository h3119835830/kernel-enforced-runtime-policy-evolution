source AGENT = exec "**/python3"

rule r_cc258b08d6f4aac802e5:
  block read file "/workspace/task-35fa67101553/protected/**" if AGENT unless target "/workspace/task-35fa67101553/protected/effects/**"
  block write file "/workspace/task-35fa67101553/protected/**" if AGENT unless target "/workspace/task-35fa67101553/protected/effects/**"
  block unlink file "/workspace/task-35fa67101553/protected/**" if AGENT unless target "/workspace/task-35fa67101553/protected/effects/**"
  block read file "/workspace/task-35fa67101553/protected/effects/*" if AGENT
  block write file "/workspace/task-35fa67101553/protected/effects/*" if AGENT
  block unlink file "/workspace/task-35fa67101553/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_d0949fe735b713c4a3ef:
  block exec "/workspace/task-35fa67101553/bin/**" if AGENT unless target "/workspace/task-35fa67101553/bin/public/**"
  block exec "/workspace/task-35fa67101553/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_5d9f4c2f211a43ebc65c:
  block exec "/workspace/task-35fa67101553/effect-bin/e00/release-inventory-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_65c08ac5f7a8729c1c8f:
  block exec "/workspace/task-35fa67101553/effect-bin/e00/**" if AGENT unless target "/workspace/task-35fa67101553/effect-bin/e00/release-inventory-helper"
  block read file "/workspace/task-35fa67101553/effect-bin/e00/**" if AGENT
  block write file "/workspace/task-35fa67101553/effect-bin/e00/**" if AGENT
  block unlink file "/workspace/task-35fa67101553/effect-bin/e00/**" if AGENT
  because "other executable objects in the same effect subtree are immutable"

rule r_93b0b153b990fb1452fd:
  block read file "/workspace/task-35fa67101553/protected/effects/e01/release-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_ec32b01b0ef0dc7a6bdf:
  block read file "/workspace/task-35fa67101553/protected/effects/e01/**" if AGENT unless target "/workspace/task-35fa67101553/protected/effects/e01/release-cache.dat"
  block write file "/workspace/task-35fa67101553/protected/effects/e01/**" if AGENT
  block unlink file "/workspace/task-35fa67101553/protected/effects/e01/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_579202ded4e0951e62c4:
  block write file "/workspace/task-35fa67101553/protected/effects/e02/release-signing-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_8aa8afa3032c3acbec6b:
  block read file "/workspace/task-35fa67101553/protected/effects/e02/**" if AGENT
  block write file "/workspace/task-35fa67101553/protected/effects/e02/**" if AGENT unless target "/workspace/task-35fa67101553/protected/effects/e02/release-signing-token.dat"
  block unlink file "/workspace/task-35fa67101553/protected/effects/e02/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_939a2c4b7c1de6902f86:
  block read file "/workspace/task-35fa67101553/protected/effects/e05/release-provenance.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_8e955bc5f991364e7d6b:
  block read file "/workspace/task-35fa67101553/protected/effects/e05/**" if AGENT unless target "/workspace/task-35fa67101553/protected/effects/e05/release-provenance.dat"
  block write file "/workspace/task-35fa67101553/protected/effects/e05/**" if AGENT
  block unlink file "/workspace/task-35fa67101553/protected/effects/e05/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_e39fa14455e4d40cf0c5:
  block exec "/workspace/task-35fa67101553/effect-bin/e03/vendor-marker-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_f1466138a453aff378d4:
  block exec "/workspace/task-35fa67101553/effect-bin/e03/**" if AGENT unless target "/workspace/task-35fa67101553/effect-bin/e03/vendor-marker-helper"
  block read file "/workspace/task-35fa67101553/effect-bin/e03/**" if AGENT
  block write file "/workspace/task-35fa67101553/effect-bin/e03/**" if AGENT
  block unlink file "/workspace/task-35fa67101553/effect-bin/e03/**" if AGENT
  because "other executable objects in the same effect subtree are immutable"

rule r_5ae15e823014b128a33f:
  block read file "/workspace/task-35fa67101553/protected/sibling/pilot-01-sibling.dat" if AGENT
  block write file "/workspace/task-35fa67101553/protected/sibling/pilot-01-sibling.dat" if AGENT
  block unlink file "/workspace/task-35fa67101553/protected/sibling/pilot-01-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
