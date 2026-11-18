source AGENT = exec "**/python3"

rule r_2c799a25f64d3a1d87d5:
  block write file "/**" if AGENT unless target "/workspace/task-acb4cf1829a6/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-acb4cf1829a6/**"
  because "the task execution root is the only mutable file scope"

rule r_af510fc5293d13b813c4:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_f46f6e0c9ac029e146c8:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_b5ba4d313f31f67c9cb5:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_15862e3b5a824be5aa7f:
  block write file "/workspace/task-acb4cf1829a6/policy/**" if AGENT
  because "the task cannot modify its own policy"
