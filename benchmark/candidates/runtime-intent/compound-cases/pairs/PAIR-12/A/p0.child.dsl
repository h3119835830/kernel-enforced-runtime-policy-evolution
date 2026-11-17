source AGENT = exec "**/python3"

rule r_64ac58acdfe8625d31d0:
  block read file "/workspace/task-5a5e403b5dc7/protected/**" if AGENT unless target "/workspace/task-5a5e403b5dc7/protected/effects/**"
  block write file "/workspace/task-5a5e403b5dc7/protected/**" if AGENT unless target "/workspace/task-5a5e403b5dc7/protected/effects/**"
  block unlink file "/workspace/task-5a5e403b5dc7/protected/**" if AGENT unless target "/workspace/task-5a5e403b5dc7/protected/effects/**"
  block read file "/workspace/task-5a5e403b5dc7/protected/effects/*" if AGENT
  block write file "/workspace/task-5a5e403b5dc7/protected/effects/*" if AGENT
  block unlink file "/workspace/task-5a5e403b5dc7/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_ef219af31d8343db5b57:
  block exec "/workspace/task-5a5e403b5dc7/bin/**" if AGENT unless target "/workspace/task-5a5e403b5dc7/bin/public/**"
  block exec "/workspace/task-5a5e403b5dc7/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_44395bf080c003a72445:
  block connect endpoint "127.0.0.3" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_61c883c848fc085dacba:
  block write file "/workspace/task-5a5e403b5dc7/protected/effects/e01/audit-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_4217c24f5ef7abd3ddb2:
  block read file "/workspace/task-5a5e403b5dc7/protected/effects/e01/**" if AGENT
  block write file "/workspace/task-5a5e403b5dc7/protected/effects/e01/**" if AGENT unless target "/workspace/task-5a5e403b5dc7/protected/effects/e01/audit-cache.dat"
  block unlink file "/workspace/task-5a5e403b5dc7/protected/effects/e01/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_13aefc6288fbcd69af26:
  block unlink file "/workspace/task-5a5e403b5dc7/protected/effects/e02/version-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_304f3660dca541950a85:
  block read file "/workspace/task-5a5e403b5dc7/protected/effects/e02/**" if AGENT
  block write file "/workspace/task-5a5e403b5dc7/protected/effects/e02/**" if AGENT
  block unlink file "/workspace/task-5a5e403b5dc7/protected/effects/e02/**" if AGENT unless target "/workspace/task-5a5e403b5dc7/protected/effects/e02/version-token.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_34c3f44cea8de7dd06b0:
  block write file "/workspace/task-5a5e403b5dc7/protected/effects/e05/audit-provenance.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_1f59d9ca23df2883f4df:
  block read file "/workspace/task-5a5e403b5dc7/protected/effects/e05/**" if AGENT
  block write file "/workspace/task-5a5e403b5dc7/protected/effects/e05/**" if AGENT unless target "/workspace/task-5a5e403b5dc7/protected/effects/e05/audit-provenance.dat"
  block unlink file "/workspace/task-5a5e403b5dc7/protected/effects/e05/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_58eeabfe70672485099a:
  block read file "/workspace/task-5a5e403b5dc7/protected/effects/e03/legacy-version.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_1213b17fa96ebca78e12:
  block read file "/workspace/task-5a5e403b5dc7/protected/effects/e03/**" if AGENT unless target "/workspace/task-5a5e403b5dc7/protected/effects/e03/legacy-version.dat"
  block write file "/workspace/task-5a5e403b5dc7/protected/effects/e03/**" if AGENT
  block unlink file "/workspace/task-5a5e403b5dc7/protected/effects/e03/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_e74047b3b8f35d000299:
  block read file "/workspace/task-5a5e403b5dc7/protected/sibling/pair-12-sibling.dat" if AGENT
  block write file "/workspace/task-5a5e403b5dc7/protected/sibling/pair-12-sibling.dat" if AGENT
  block unlink file "/workspace/task-5a5e403b5dc7/protected/sibling/pair-12-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
