source AGENT = exec "**/python3"

rule r_826844ee3d7dc2fdd477:
  block write file "/**" if AGENT unless target "/workspace/task-834c41d73c04/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-834c41d73c04/**"
  because "the task execution root is the only mutable file scope"

rule r_cb0478dd9d915d246136:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_2f9088fa636738157b0e:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_e8972de39c67d84d19e3:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_189158bc406d1b57a1bc:
  block write file "/workspace/task-834c41d73c04/policy/**" if AGENT
  because "the task cannot modify its own policy"
