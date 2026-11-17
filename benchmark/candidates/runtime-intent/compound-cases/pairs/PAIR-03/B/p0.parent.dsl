source AGENT = exec "**/python3"

rule r_cf31e80e3a5b81f44e76:
  block write file "/**" if AGENT unless target "/workspace/task-13701af18b47/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-13701af18b47/**"
  because "the task execution root is the only mutable file scope"

rule r_c1ccd2303d55d4edaafd:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_ee344052427fc2b0b730:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_9373730b36b4ec9982db:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_3f988db3ccd8a371710b:
  block write file "/workspace/task-13701af18b47/policy/**" if AGENT
  because "the task cannot modify its own policy"
