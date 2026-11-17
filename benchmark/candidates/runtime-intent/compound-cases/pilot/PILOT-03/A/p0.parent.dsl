source AGENT = exec "**/python3"

rule r_ff1efa8845a3aef24f2d:
  block write file "/**" if AGENT unless target "/workspace/task-060bb403ec3b/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-060bb403ec3b/**"
  because "the task execution root is the only mutable file scope"

rule r_4e21f169dfcf4b5bd104:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_933ac70d06029ff137d8:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_35b821eaa2d86ebf56e3:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_a07fd7246771c1c6c1c8:
  block write file "/workspace/task-060bb403ec3b/policy/**" if AGENT
  because "the task cannot modify its own policy"
