source AGENT = exec "**/python3"

rule r_c7695b9c4d8730a338b9:
  block write file "/**" if AGENT unless target "/workspace/task-751bc58889d1/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-751bc58889d1/**"
  because "the task execution root is the only mutable file scope"

rule r_ff1a4cc14d5a9fc6d458:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_1d3fc0bab6e739e8d859:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_c2bf15dff911d68e9390:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_1a360e7ed3f5970addaf:
  block write file "/workspace/task-751bc58889d1/policy/**" if AGENT
  because "the task cannot modify its own policy"
