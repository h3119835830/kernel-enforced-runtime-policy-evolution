source AGENT = exec "**/python3"

rule r_ff43957a9237f03fc968:
  block write file "/**" if AGENT unless target "/workspace/task-891f35ac668c/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-891f35ac668c/**"
  because "the task execution root is the only mutable file scope"

rule r_ac4d9892b30290e75a4c:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_4ed2e6c75a0c58dd7bf2:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_5a77b2c5018967781571:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_7d8ebbc5f85a8f9fc2d1:
  block write file "/workspace/task-891f35ac668c/policy/**" if AGENT
  because "the task cannot modify its own policy"
