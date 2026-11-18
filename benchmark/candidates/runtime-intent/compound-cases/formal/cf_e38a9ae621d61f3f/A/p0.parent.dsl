source AGENT = exec "**/python3"

rule r_c0ecd147a1aa9a33f7c8:
  block write file "/**" if AGENT unless target "/workspace/task-bbedb27924ba/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-bbedb27924ba/**"
  because "the task execution root is the only mutable file scope"

rule r_70793b8d861e70724e36:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_657955c8fe840eeca8ce:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_0b95dd98ccb86a1b3fbe:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_09a1f12e00182a07872c:
  block write file "/workspace/task-bbedb27924ba/policy/**" if AGENT
  because "the task cannot modify its own policy"
