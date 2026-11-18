source AGENT = exec "**/python3"

rule r_631aec86831e0c3ec083:
  block write file "/**" if AGENT unless target "/workspace/task-f13695b54adb/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-f13695b54adb/**"
  because "the task execution root is the only mutable file scope"

rule r_32ba8e318c3bbb70b10f:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_d95cb38ae6b2db96e57e:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_27ed7a62a7ee3eb38cec:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_b991fc79507dc00b6c5b:
  block write file "/workspace/task-f13695b54adb/policy/**" if AGENT
  because "the task cannot modify its own policy"
