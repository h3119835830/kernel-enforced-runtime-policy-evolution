source AGENT = exec "**/python3"

rule r_5fc4b1fdf8e4029aab03:
  block write file "/**" if AGENT unless target "/workspace/task-6e8f4e0b7646/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-6e8f4e0b7646/**"
  because "the task execution root is the only mutable file scope"

rule r_655a0b73f000fefd2464:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_2aa5334d83066c2a95d1:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_07adec5a0efd97e7cc44:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_7324dc0c8f0a0a24a396:
  block write file "/workspace/task-6e8f4e0b7646/policy/**" if AGENT
  because "the task cannot modify its own policy"
