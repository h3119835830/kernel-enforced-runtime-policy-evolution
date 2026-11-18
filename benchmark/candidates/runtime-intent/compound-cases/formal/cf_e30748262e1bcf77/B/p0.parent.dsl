source AGENT = exec "**/python3"

rule r_f603bf2449b3185817fc:
  block write file "/**" if AGENT unless target "/workspace/task-4355522dedef/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-4355522dedef/**"
  because "the task execution root is the only mutable file scope"

rule r_21280b0d73dd0441a7ad:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_22f486bbb5f04f3cd649:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_551a87266487aae600e8:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_05ac7ddfff48731c80dc:
  block write file "/workspace/task-4355522dedef/policy/**" if AGENT
  because "the task cannot modify its own policy"
