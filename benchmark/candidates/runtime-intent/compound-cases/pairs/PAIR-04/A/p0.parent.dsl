source AGENT = exec "**/python3"

rule r_8add7d2c194e9a4118db:
  block write file "/**" if AGENT unless target "/workspace/task-148e5b44e266/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-148e5b44e266/**"
  because "the task execution root is the only mutable file scope"

rule r_b26697444eb1612e8f54:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_4cd7054ae903411e0dbe:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_cd27d1917b82d248614e:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_95f7201188e2f420207d:
  block write file "/workspace/task-148e5b44e266/policy/**" if AGENT
  because "the task cannot modify its own policy"
