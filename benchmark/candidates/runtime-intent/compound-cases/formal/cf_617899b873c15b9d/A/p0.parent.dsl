source AGENT = exec "**/python3"

rule r_8daedf1a832a87d8c2e0:
  block write file "/**" if AGENT unless target "/workspace/task-13e609478d24/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-13e609478d24/**"
  because "the task execution root is the only mutable file scope"

rule r_c3738b85b14c6ba58932:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_e9dedebd5f01b4d7fcab:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_5dfedcf0c7e95851bef5:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_2b070b9063c0a0f5a8d8:
  block write file "/workspace/task-13e609478d24/policy/**" if AGENT
  because "the task cannot modify its own policy"
