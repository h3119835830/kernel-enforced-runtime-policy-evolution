source AGENT = exec "**/python3"

rule r_dceaffc4e7cab2855ec7:
  block write file "/**" if AGENT unless target "/workspace/task-0086eb3eab98/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-0086eb3eab98/**"
  because "the task execution root is the only mutable file scope"

rule r_11b1112ed8af10ff8238:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_3f8fb93ace4014070b73:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_696785dd3e599787e9ec:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_80ac2b85fe5235c084c5:
  block write file "/workspace/task-0086eb3eab98/policy/**" if AGENT
  because "the task cannot modify its own policy"
