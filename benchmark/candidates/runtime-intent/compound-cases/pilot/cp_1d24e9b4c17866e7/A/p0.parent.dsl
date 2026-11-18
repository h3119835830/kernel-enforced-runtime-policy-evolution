source AGENT = exec "**/python3"

rule r_bbf130af8b38106d2a68:
  block write file "/**" if AGENT unless target "/workspace/task-0a2b4bd76b39/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-0a2b4bd76b39/**"
  because "the task execution root is the only mutable file scope"

rule r_fb90c17a6cb71e9a36f2:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_c4799dd6720c61512c2d:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_9a3ead278992f58682ad:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_0b08e11d85aa524afc14:
  block write file "/workspace/task-0a2b4bd76b39/policy/**" if AGENT
  because "the task cannot modify its own policy"
