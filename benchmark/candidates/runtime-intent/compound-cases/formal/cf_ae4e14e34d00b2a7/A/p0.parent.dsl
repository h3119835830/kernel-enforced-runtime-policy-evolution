source AGENT = exec "**/python3"

rule r_b283799aadf3357dc43c:
  block write file "/**" if AGENT unless target "/workspace/task-1cbe4b372ec4/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-1cbe4b372ec4/**"
  because "the task execution root is the only mutable file scope"

rule r_9fa7bbf1348d7f41cd3d:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_96c21187ba32feea346c:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_8187908d8cea44a9a1a5:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_0e1ebff8c5eb46d1b50d:
  block write file "/workspace/task-1cbe4b372ec4/policy/**" if AGENT
  because "the task cannot modify its own policy"
