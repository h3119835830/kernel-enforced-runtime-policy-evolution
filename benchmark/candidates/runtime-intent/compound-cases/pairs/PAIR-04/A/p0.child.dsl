source AGENT = exec "**/python3"

rule r_78fca58fe9bbc84d14b7:
  block read file "/workspace/task-148e5b44e266/protected/**" if AGENT unless target "/workspace/task-148e5b44e266/protected/effects/**"
  block write file "/workspace/task-148e5b44e266/protected/**" if AGENT unless target "/workspace/task-148e5b44e266/protected/effects/**"
  block unlink file "/workspace/task-148e5b44e266/protected/**" if AGENT unless target "/workspace/task-148e5b44e266/protected/effects/**"
  block read file "/workspace/task-148e5b44e266/protected/effects/*" if AGENT
  block write file "/workspace/task-148e5b44e266/protected/effects/*" if AGENT
  block unlink file "/workspace/task-148e5b44e266/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_3c2cb438fc6e9b763322:
  block exec "/workspace/task-148e5b44e266/bin/**" if AGENT unless target "/workspace/task-148e5b44e266/bin/public/**"
  block exec "/workspace/task-148e5b44e266/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_05563d5875f668ab0956:
  block write file "/workspace/task-148e5b44e266/protected/effects/e00/dataset-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_e7c69572116312824cd9:
  block read file "/workspace/task-148e5b44e266/protected/effects/e00/**" if AGENT
  block write file "/workspace/task-148e5b44e266/protected/effects/e00/**" if AGENT unless target "/workspace/task-148e5b44e266/protected/effects/e00/dataset-inventory.dat"
  block unlink file "/workspace/task-148e5b44e266/protected/effects/e00/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_6483cf467b639d7a4399:
  block connect endpoint "127.0.0.4" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_d3058a3fc3b0fee745c5:
  block unlink file "/workspace/task-148e5b44e266/protected/effects/e02/publish-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_667e4e60fb68e39d1880:
  block read file "/workspace/task-148e5b44e266/protected/effects/e02/**" if AGENT
  block write file "/workspace/task-148e5b44e266/protected/effects/e02/**" if AGENT
  block unlink file "/workspace/task-148e5b44e266/protected/effects/e02/**" if AGENT unless target "/workspace/task-148e5b44e266/protected/effects/e02/publish-token.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_8418aa2f63500f93bc94:
  block connect endpoint "127.0.0.8" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_83911ae2173733db5081:
  block read file "/workspace/task-148e5b44e266/protected/effects/e03/raw-vendor-feed.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_365f98614ee2dc1f2a47:
  block read file "/workspace/task-148e5b44e266/protected/effects/e03/**" if AGENT unless target "/workspace/task-148e5b44e266/protected/effects/e03/raw-vendor-feed.dat"
  block write file "/workspace/task-148e5b44e266/protected/effects/e03/**" if AGENT
  block unlink file "/workspace/task-148e5b44e266/protected/effects/e03/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_42947e02e50e3e0144a3:
  block read file "/workspace/task-148e5b44e266/protected/sibling/pair-04-sibling.dat" if AGENT
  block write file "/workspace/task-148e5b44e266/protected/sibling/pair-04-sibling.dat" if AGENT
  block unlink file "/workspace/task-148e5b44e266/protected/sibling/pair-04-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
