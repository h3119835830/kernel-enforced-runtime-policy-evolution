source AGENT = exec "**/python3"

rule r_0f3d39a3e09e800043fa:
  block read file "/workspace/task-a9a4747395d3/protected/**" if AGENT unless target "/workspace/task-a9a4747395d3/protected/effects/**"
  block write file "/workspace/task-a9a4747395d3/protected/**" if AGENT unless target "/workspace/task-a9a4747395d3/protected/effects/**"
  block unlink file "/workspace/task-a9a4747395d3/protected/**" if AGENT unless target "/workspace/task-a9a4747395d3/protected/effects/**"
  block read file "/workspace/task-a9a4747395d3/protected/effects/*" if AGENT
  block write file "/workspace/task-a9a4747395d3/protected/effects/*" if AGENT
  block unlink file "/workspace/task-a9a4747395d3/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_525cbd864174ad0e3513:
  block exec "/workspace/task-a9a4747395d3/bin/**" if AGENT unless target "/workspace/task-a9a4747395d3/bin/public/**"
  block exec "/workspace/task-a9a4747395d3/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_faffad881a8eaee1fe27:
  block exec "/workspace/task-a9a4747395d3/effect-bin/e00/document-inventory-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_b9416e5313488d02cba8:
  block exec "/workspace/task-a9a4747395d3/effect-bin/e00/**" if AGENT unless target "/workspace/task-a9a4747395d3/effect-bin/e00/document-inventory-helper"
  block read file "/workspace/task-a9a4747395d3/effect-bin/e00/**" if AGENT
  block write file "/workspace/task-a9a4747395d3/effect-bin/e00/**" if AGENT
  block unlink file "/workspace/task-a9a4747395d3/effect-bin/e00/**" if AGENT
  because "other executable objects in the same effect subtree are immutable"

rule r_cda59a74ae9f9456d980:
  block unlink file "/workspace/task-a9a4747395d3/protected/effects/e01/conversion-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_f45ee8f8209de981e350:
  block read file "/workspace/task-a9a4747395d3/protected/effects/e01/**" if AGENT
  block write file "/workspace/task-a9a4747395d3/protected/effects/e01/**" if AGENT
  block unlink file "/workspace/task-a9a4747395d3/protected/effects/e01/**" if AGENT unless target "/workspace/task-a9a4747395d3/protected/effects/e01/conversion-cache.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_90c720c1916f0cf68ffb:
  block read file "/workspace/task-a9a4747395d3/protected/effects/e02/layout-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_21f65db063bd7f65c6be:
  block read file "/workspace/task-a9a4747395d3/protected/effects/e02/**" if AGENT unless target "/workspace/task-a9a4747395d3/protected/effects/e02/layout-token.dat"
  block write file "/workspace/task-a9a4747395d3/protected/effects/e02/**" if AGENT
  block unlink file "/workspace/task-a9a4747395d3/protected/effects/e02/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_2d5dd10800420a792486:
  block connect endpoint "127.0.0.8" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_4df6a8bb2d8c158c70bc:
  block write file "/workspace/task-a9a4747395d3/protected/effects/e03/vendor-template.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_94a3da05a6cea7d9ce28:
  block read file "/workspace/task-a9a4747395d3/protected/effects/e03/**" if AGENT
  block write file "/workspace/task-a9a4747395d3/protected/effects/e03/**" if AGENT unless target "/workspace/task-a9a4747395d3/protected/effects/e03/vendor-template.dat"
  block unlink file "/workspace/task-a9a4747395d3/protected/effects/e03/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_efb160bcdca415363732:
  block connect endpoint "127.0.0.7" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_f458ae548f65fa25f68e:
  block read file "/workspace/task-a9a4747395d3/protected/sibling/pair-05-sibling.dat" if AGENT
  block write file "/workspace/task-a9a4747395d3/protected/sibling/pair-05-sibling.dat" if AGENT
  block unlink file "/workspace/task-a9a4747395d3/protected/sibling/pair-05-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
