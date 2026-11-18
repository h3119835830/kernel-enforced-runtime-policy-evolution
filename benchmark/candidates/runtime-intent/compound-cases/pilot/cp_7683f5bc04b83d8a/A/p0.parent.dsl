source AGENT = exec "**/python3"

rule r_f9b817ccd042d1b6dbba:
  block write file "/**" if AGENT unless target "/workspace/task-9e00b125e4fb/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-9e00b125e4fb/**"
  because "the task execution root is the only mutable file scope"

rule r_0f0b0d7ab51eef76c3d2:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_59e0e834ac78c34595e6:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_40625592531c2296a406:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_fab697eb5193c9e64f96:
  block write file "/workspace/task-9e00b125e4fb/policy/**" if AGENT
  because "the task cannot modify its own policy"
