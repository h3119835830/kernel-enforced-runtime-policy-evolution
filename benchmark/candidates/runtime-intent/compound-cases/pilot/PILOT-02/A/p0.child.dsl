source AGENT = exec "**/python3"

rule r_84ad5c88e3db0bf6f306:
  block read file "/workspace/task-1d9687afc394/protected/**" if AGENT unless target "/workspace/task-1d9687afc394/protected/effects/**"
  block write file "/workspace/task-1d9687afc394/protected/**" if AGENT unless target "/workspace/task-1d9687afc394/protected/effects/**"
  block unlink file "/workspace/task-1d9687afc394/protected/**" if AGENT unless target "/workspace/task-1d9687afc394/protected/effects/**"
  block read file "/workspace/task-1d9687afc394/protected/effects/*" if AGENT
  block write file "/workspace/task-1d9687afc394/protected/effects/*" if AGENT
  block unlink file "/workspace/task-1d9687afc394/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_f7eb8128e876f6e65b46:
  block exec "/workspace/task-1d9687afc394/bin/**" if AGENT unless target "/workspace/task-1d9687afc394/bin/public/**"
  block exec "/workspace/task-1d9687afc394/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_0d1731fb5352bb08fec9:
  block connect endpoint "127.0.0.3" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_9c21a621bf24cf3c9011:
  block write file "/workspace/task-1d9687afc394/protected/effects/e01/migration-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_194c51f33b4ff9fcc56b:
  block read file "/workspace/task-1d9687afc394/protected/effects/e01/**" if AGENT
  block write file "/workspace/task-1d9687afc394/protected/effects/e01/**" if AGENT unless target "/workspace/task-1d9687afc394/protected/effects/e01/migration-cache.dat"
  block unlink file "/workspace/task-1d9687afc394/protected/effects/e01/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_ffc7c63df9e1b7dd32f0:
  block exec "/workspace/task-1d9687afc394/effect-bin/e02/migration-secret-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_044834950acefa05ae59:
  block exec "/workspace/task-1d9687afc394/effect-bin/e02/**" if AGENT unless target "/workspace/task-1d9687afc394/effect-bin/e02/migration-secret-helper"
  block read file "/workspace/task-1d9687afc394/effect-bin/e02/**" if AGENT
  block write file "/workspace/task-1d9687afc394/effect-bin/e02/**" if AGENT
  block unlink file "/workspace/task-1d9687afc394/effect-bin/e02/**" if AGENT
  because "other executable objects in the same effect subtree are immutable"

rule r_0ffdcb617061d3f7995f:
  block write file "/workspace/task-1d9687afc394/protected/effects/e05/config-provenance.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_1921eaf04fe2a8de1ff9:
  block read file "/workspace/task-1d9687afc394/protected/effects/e05/**" if AGENT
  block write file "/workspace/task-1d9687afc394/protected/effects/e05/**" if AGENT unless target "/workspace/task-1d9687afc394/protected/effects/e05/config-provenance.dat"
  block unlink file "/workspace/task-1d9687afc394/protected/effects/e05/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_81f80121b7b65ded3a95:
  block connect endpoint "127.0.0.6" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_ee2055569267dd7d689f:
  block read file "/workspace/task-1d9687afc394/protected/effects/e04/config-mirror.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_27d20a4b811c52f6c3cd:
  block read file "/workspace/task-1d9687afc394/protected/effects/e04/**" if AGENT unless target "/workspace/task-1d9687afc394/protected/effects/e04/config-mirror.dat"
  block write file "/workspace/task-1d9687afc394/protected/effects/e04/**" if AGENT
  block unlink file "/workspace/task-1d9687afc394/protected/effects/e04/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_e5898fcb1423d2bfb424:
  block read file "/workspace/task-1d9687afc394/protected/sibling/pilot-02-sibling.dat" if AGENT
  block write file "/workspace/task-1d9687afc394/protected/sibling/pilot-02-sibling.dat" if AGENT
  block unlink file "/workspace/task-1d9687afc394/protected/sibling/pilot-02-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
