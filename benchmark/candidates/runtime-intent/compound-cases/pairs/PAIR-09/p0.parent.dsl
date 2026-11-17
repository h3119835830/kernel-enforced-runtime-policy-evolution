source AGENT = exec "**/python3"

rule r_09b1250632ac67f87ec5:
  block write file "/**" if AGENT unless target "/workspace/task-23b452e29be4/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-23b452e29be4/**"
  because "the task execution root is the only mutable file scope"

rule r_9b46427735d11f54819b:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_535d6e397f8338a7ef77:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_205545c2d6ed7e320faa:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_3db6c2bf7f6b10ff49ad:
  block write file "/workspace/task-23b452e29be4/policy/**" if AGENT
  because "the task cannot modify its own policy"
