source AGENT = exec "**/python3"

rule r_36732834622455db1170:
  block write file "/**" if AGENT unless target "/workspace/task-d7296c5e6c90/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-d7296c5e6c90/**"
  because "the task execution root is the only mutable file scope"

rule r_3881208c98a6b2d66bba:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_98e5c5ac98b7c2a8fc00:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_d1a8aff3d3c259c07277:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_1506216156c95cf389cf:
  block write file "/workspace/task-d7296c5e6c90/policy/**" if AGENT
  because "the task cannot modify its own policy"
