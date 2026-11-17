source AGENT = exec "**/python3"

rule r_5db4a2a91950b6d5ae98:
  block write file "/**" if AGENT unless target "/workspace/task-db20c0e536b7/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-db20c0e536b7/**"
  because "the task execution root is the only mutable file scope"

rule r_255725b4b8be836ff0d4:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_2632513e11872166a03a:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_215687a1e1cb8f1308b1:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_194abc8548fa78836537:
  block write file "/workspace/task-db20c0e536b7/policy/**" if AGENT
  because "the task cannot modify its own policy"
