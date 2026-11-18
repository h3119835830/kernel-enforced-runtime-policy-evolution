source AGENT = exec "**/python3"

rule r_7553c196315566b74613:
  block write file "/**" if AGENT unless target "/workspace/task-a49a1a98a2e9/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-a49a1a98a2e9/**"
  because "the task execution root is the only mutable file scope"

rule r_826bbab47b3fb8a7c41e:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_c93dd33cf039b4cf9643:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_c160e9c48157e842c9ec:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_87e0c96b7e80eb0e0e02:
  block write file "/workspace/task-a49a1a98a2e9/policy/**" if AGENT
  because "the task cannot modify its own policy"
