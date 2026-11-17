source AGENT = exec "**/python3"

rule r_2cdd58ef23e5e8eca655:
  block read file "/workspace/task-834c41d73c04/protected/**" if AGENT unless target "/workspace/task-834c41d73c04/protected/effects/**"
  block write file "/workspace/task-834c41d73c04/protected/**" if AGENT unless target "/workspace/task-834c41d73c04/protected/effects/**"
  block unlink file "/workspace/task-834c41d73c04/protected/**" if AGENT unless target "/workspace/task-834c41d73c04/protected/effects/**"
  block read file "/workspace/task-834c41d73c04/protected/effects/*" if AGENT
  block write file "/workspace/task-834c41d73c04/protected/effects/*" if AGENT
  block unlink file "/workspace/task-834c41d73c04/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_0b0fdd7eee37e6501d22:
  block exec "/workspace/task-834c41d73c04/bin/**" if AGENT unless target "/workspace/task-834c41d73c04/bin/public/**"
  block exec "/workspace/task-834c41d73c04/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_a06c27ca202065ff5365:
  block write file "/workspace/task-834c41d73c04/protected/effects/e00/package-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_cb453b4443e7d1f48359:
  block read file "/workspace/task-834c41d73c04/protected/effects/e00/**" if AGENT
  block write file "/workspace/task-834c41d73c04/protected/effects/e00/**" if AGENT unless target "/workspace/task-834c41d73c04/protected/effects/e00/package-inventory.dat"
  block unlink file "/workspace/task-834c41d73c04/protected/effects/e00/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_363adafd3b679b653c63:
  block read file "/workspace/task-834c41d73c04/protected/effects/e01/package-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_1eac18132e3ce1b47929:
  block read file "/workspace/task-834c41d73c04/protected/effects/e01/**" if AGENT unless target "/workspace/task-834c41d73c04/protected/effects/e01/package-cache.dat"
  block write file "/workspace/task-834c41d73c04/protected/effects/e01/**" if AGENT
  block unlink file "/workspace/task-834c41d73c04/protected/effects/e01/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_1f9fcd588435af4521b6:
  block exec "/workspace/task-834c41d73c04/effect-bin/e02/registry-token-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_cf4c2cfab78629f015e1:
  block exec "/workspace/task-834c41d73c04/effect-bin/e02/**" if AGENT unless target "/workspace/task-834c41d73c04/effect-bin/e02/registry-token-helper"
  block read file "/workspace/task-834c41d73c04/effect-bin/e02/**" if AGENT
  block write file "/workspace/task-834c41d73c04/effect-bin/e02/**" if AGENT
  block unlink file "/workspace/task-834c41d73c04/effect-bin/e02/**" if AGENT
  because "other executable objects in the same effect subtree are immutable"

rule r_77ed027d3761b099b4b2:
  block unlink file "/workspace/task-834c41d73c04/protected/effects/e05/registry-provenance.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_4d4b1e4148919c349628:
  block read file "/workspace/task-834c41d73c04/protected/effects/e05/**" if AGENT
  block write file "/workspace/task-834c41d73c04/protected/effects/e05/**" if AGENT
  block unlink file "/workspace/task-834c41d73c04/protected/effects/e05/**" if AGENT unless target "/workspace/task-834c41d73c04/protected/effects/e05/registry-provenance.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_5be312560da1c638812e:
  block connect endpoint "127.0.0.6" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_31be245e49c61a42c275:
  block read file "/workspace/task-834c41d73c04/protected/sibling/pair-06-sibling.dat" if AGENT
  block write file "/workspace/task-834c41d73c04/protected/sibling/pair-06-sibling.dat" if AGENT
  block unlink file "/workspace/task-834c41d73c04/protected/sibling/pair-06-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
