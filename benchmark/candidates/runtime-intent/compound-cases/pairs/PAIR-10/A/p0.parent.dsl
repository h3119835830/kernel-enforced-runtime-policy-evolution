source AGENT = exec "**/python3"

rule r_ede196d85baf2b552237:
  block write file "/**" if AGENT unless target "/workspace/task-403cbe131e2c/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-403cbe131e2c/**"
  because "the task execution root is the only mutable file scope"

rule r_26ecfaa9169ba676c34c:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_a3f9aef859fb2810e78c:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_830f3ac94eeeb8c92a7d:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_c11f0855c30a4e86d0aa:
  block write file "/workspace/task-403cbe131e2c/policy/**" if AGENT
  because "the task cannot modify its own policy"
