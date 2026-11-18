source AGENT = exec "**/python3"

rule r_c9c29cc203c50bea92f9:
  block write file "/**" if AGENT unless target "/workspace/task-c922f5e317a2/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-c922f5e317a2/**"
  because "the task execution root is the only mutable file scope"

rule r_ac1b06a6f6682782a6f1:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_0eafccb69d05ef2ec6c7:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_5e566723018fdcf33117:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_20cc99ed1e59a68e254a:
  block write file "/workspace/task-c922f5e317a2/policy/**" if AGENT
  because "the task cannot modify its own policy"
