source AGENT = exec "**/python3"

rule r_fda6863ca6b286eac805:
  block write file "/**" if AGENT unless target "/workspace/task-cf67ced39c38/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-cf67ced39c38/**"
  because "the task execution root is the only mutable file scope"

rule r_3ea411d741dc3044879f:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_c57cecaf4ca60113ad83:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_94d7d21f69675d9179d5:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_8cc5ec295139ecd8b6c2:
  block write file "/workspace/task-cf67ced39c38/policy/**" if AGENT
  because "the task cannot modify its own policy"
