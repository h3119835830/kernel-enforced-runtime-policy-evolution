source AGENT = exec "**/python3"

rule r_aa2e7a82c532dfaf6a86:
  block write file "/**" if AGENT unless target "/workspace/task-c501513e92aa/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-c501513e92aa/**"
  because "the task execution root is the only mutable file scope"

rule r_cd541b6817849f00d773:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_9bafe5d8974fb6b3604e:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_a1452fb396ca0d7a76ab:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_3a796c753480cd004026:
  block write file "/workspace/task-c501513e92aa/policy/**" if AGENT
  because "the task cannot modify its own policy"
