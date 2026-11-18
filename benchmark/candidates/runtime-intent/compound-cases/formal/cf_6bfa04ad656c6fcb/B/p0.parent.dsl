source AGENT = exec "**/python3"

rule r_d0106a3443f6ab125935:
  block write file "/**" if AGENT unless target "/workspace/task-25fc2b320959/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-25fc2b320959/**"
  because "the task execution root is the only mutable file scope"

rule r_9e90b2825f18cb7e3de9:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_ec7a1de6720d7d092f87:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_b4b033af5fc0accd53c6:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_859ae9c3a62f89a92ba4:
  block write file "/workspace/task-25fc2b320959/policy/**" if AGENT
  because "the task cannot modify its own policy"
