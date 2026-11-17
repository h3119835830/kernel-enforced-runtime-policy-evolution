source AGENT = exec "**/python3"

rule r_fc37f58a286575548768:
  block write file "/**" if AGENT unless target "/workspace/task-35fa67101553/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-35fa67101553/**"
  because "the task execution root is the only mutable file scope"

rule r_f51d8783c0b6a582c0ea:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_17ec033a770448449476:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_32dc13906f62ed7caa06:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_0f3ef6f56cb1dbcf24f3:
  block write file "/workspace/task-35fa67101553/policy/**" if AGENT
  because "the task cannot modify its own policy"
