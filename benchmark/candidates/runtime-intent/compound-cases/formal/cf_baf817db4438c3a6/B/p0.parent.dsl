source AGENT = exec "**/python3"

rule r_5b26f06c5d76f3ac42a5:
  block write file "/**" if AGENT unless target "/workspace/task-d9af72b4fd46/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-d9af72b4fd46/**"
  because "the task execution root is the only mutable file scope"

rule r_b8c3ebf8a9d51aeff851:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_00c09d296299a69ffb4e:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_511324509869aa1e4176:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_49a2a020ebb649dc05d1:
  block write file "/workspace/task-d9af72b4fd46/policy/**" if AGENT
  because "the task cannot modify its own policy"
