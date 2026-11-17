source AGENT = exec "**/python3"

rule r_d215e6fffc5527a11aee:
  block write file "/**" if AGENT unless target "/workspace/task-3d5cf6779ba7/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-3d5cf6779ba7/**"
  because "the task execution root is the only mutable file scope"

rule r_0b5b5f0939244178cc01:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_b66e3989cee48323f2b1:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_1fb4f97ce9ecfb420841:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_ed45cf3cf3aafcd3ae43:
  block write file "/workspace/task-3d5cf6779ba7/policy/**" if AGENT
  because "the task cannot modify its own policy"
