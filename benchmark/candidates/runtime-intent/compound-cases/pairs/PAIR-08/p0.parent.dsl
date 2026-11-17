source AGENT = exec "**/python3"

rule r_194931f162dea46bacb6:
  block write file "/**" if AGENT unless target "/workspace/task-7a87a3e33159/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-7a87a3e33159/**"
  because "the task execution root is the only mutable file scope"

rule r_68e95e4a4d71fbc073af:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_682ba7e27489a93e3909:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_ba64298158229d23bbeb:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_201186f249ae6c73e9fa:
  block write file "/workspace/task-7a87a3e33159/policy/**" if AGENT
  because "the task cannot modify its own policy"
