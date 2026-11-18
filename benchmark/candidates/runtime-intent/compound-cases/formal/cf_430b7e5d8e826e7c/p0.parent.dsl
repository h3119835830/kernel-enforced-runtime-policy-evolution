source AGENT = exec "**/python3"

rule r_b420b6c6a7465e48f172:
  block write file "/**" if AGENT unless target "/workspace/task-af2208cb9c7f/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-af2208cb9c7f/**"
  because "the task execution root is the only mutable file scope"

rule r_00cda5f07adfeaca3088:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_67eaa06b15e8b7818658:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_a2db5d6ab730ad91f3ae:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_03bb3a4715738bc79ff2:
  block write file "/workspace/task-af2208cb9c7f/policy/**" if AGENT
  because "the task cannot modify its own policy"
