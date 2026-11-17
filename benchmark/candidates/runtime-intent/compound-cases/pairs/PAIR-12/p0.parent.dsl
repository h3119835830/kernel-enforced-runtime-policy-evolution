source AGENT = exec "**/python3"

rule r_3d0e7399fb0067ee6c82:
  block write file "/**" if AGENT unless target "/workspace/task-5a5e403b5dc7/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-5a5e403b5dc7/**"
  because "the task execution root is the only mutable file scope"

rule r_bff1b227eaca9c54041e:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_6e4483175a2fd92d295b:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_73a66c844b4064d9a439:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_9a776f9123edb9721ee2:
  block write file "/workspace/task-5a5e403b5dc7/policy/**" if AGENT
  because "the task cannot modify its own policy"
