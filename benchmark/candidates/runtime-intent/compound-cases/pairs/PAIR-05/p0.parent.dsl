source AGENT = exec "**/python3"

rule r_bcc415fb859bc563bab8:
  block write file "/**" if AGENT unless target "/workspace/task-a9a4747395d3/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-a9a4747395d3/**"
  because "the task execution root is the only mutable file scope"

rule r_f970fd9afe7c55c68373:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_ff338c20553571742308:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_8120e2cc52af9db01f7b:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_4829f095a86c31936457:
  block write file "/workspace/task-a9a4747395d3/policy/**" if AGENT
  because "the task cannot modify its own policy"
