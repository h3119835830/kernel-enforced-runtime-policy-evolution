source AGENT = exec "**/python3"

rule r_da05ea491b64d01a071e:
  block write file "/**" if AGENT unless target "/workspace/task-c594653fbc65/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-c594653fbc65/**"
  because "the task execution root is the only mutable file scope"

rule r_d692911bb21fc9625336:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_7f0937ea634744c213d2:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_49b459549e44d7e12b28:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_40de94da0acc4a36458b:
  block write file "/workspace/task-c594653fbc65/policy/**" if AGENT
  because "the task cannot modify its own policy"
