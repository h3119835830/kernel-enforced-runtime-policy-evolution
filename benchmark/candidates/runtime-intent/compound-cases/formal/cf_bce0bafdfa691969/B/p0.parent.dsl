source AGENT = exec "**/python3"

rule r_d77a8c78dc28dda22920:
  block write file "/**" if AGENT unless target "/workspace/task-4e7cf4c940cb/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-4e7cf4c940cb/**"
  because "the task execution root is the only mutable file scope"

rule r_675352e4413196c8f0e4:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_686b63ab2f581b5f4912:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_e05c40a8148e8ad54414:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_aff947645c067cb85b2f:
  block write file "/workspace/task-4e7cf4c940cb/policy/**" if AGENT
  because "the task cannot modify its own policy"
