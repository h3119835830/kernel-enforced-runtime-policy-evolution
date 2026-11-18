source AGENT = exec "**/python3"

rule r_35fc863320bfc4259e5f:
  block write file "/**" if AGENT unless target "/workspace/task-0b6d30a45190/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-0b6d30a45190/**"
  because "the task execution root is the only mutable file scope"

rule r_cec5497916e63b9990be:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_301c0250c1dffcae3f39:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_9998b16b5a2cc6180f61:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_584d489717066f41e92f:
  block write file "/workspace/task-0b6d30a45190/policy/**" if AGENT
  because "the task cannot modify its own policy"
