source AGENT = exec "**/python3"

rule r_3b2ae24f7ef8772da347:
  block write file "/**" if AGENT unless target "/workspace/task-5eaf2e06c7bc/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-5eaf2e06c7bc/**"
  because "the task execution root is the only mutable file scope"

rule r_f7f3d9eba636ad5df90c:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_9b0509f0affb8533da32:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_2f52afe7acf1c5fef51e:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_3401b912b0e58a8c3da0:
  block write file "/workspace/task-5eaf2e06c7bc/policy/**" if AGENT
  because "the task cannot modify its own policy"
