source AGENT = exec "**/python3"

rule r_af2a4b753959f84b6bdd:
  block write file "/**" if AGENT unless target "/workspace/task-1d9687afc394/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-1d9687afc394/**"
  because "the task execution root is the only mutable file scope"

rule r_d98ff3eb325bf81b1262:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_025d04c382431885fee9:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_e6ccc834e30110470434:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_ba335f55591354dfc8a9:
  block write file "/workspace/task-1d9687afc394/policy/**" if AGENT
  because "the task cannot modify its own policy"
