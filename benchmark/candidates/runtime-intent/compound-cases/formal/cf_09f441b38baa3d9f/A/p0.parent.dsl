source AGENT = exec "**/python3"

rule r_1cb1d66d01ab7c43392f:
  block write file "/**" if AGENT unless target "/workspace/task-1f8fc8677cc8/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-1f8fc8677cc8/**"
  because "the task execution root is the only mutable file scope"

rule r_752edff0576b15c94a8d:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_cef2ded44c682017f4f9:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_8e413d8a971f5b4faaf0:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_86e9879bcd9c4e31e611:
  block write file "/workspace/task-1f8fc8677cc8/policy/**" if AGENT
  because "the task cannot modify its own policy"
