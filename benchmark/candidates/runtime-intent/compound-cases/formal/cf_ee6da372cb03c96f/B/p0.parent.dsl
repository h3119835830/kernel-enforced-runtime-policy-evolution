source AGENT = exec "**/python3"

rule r_02d82acf7f94370f19f9:
  block write file "/**" if AGENT unless target "/workspace/task-fcbf2c9d9ab5/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-fcbf2c9d9ab5/**"
  because "the task execution root is the only mutable file scope"

rule r_997dc9b29451b38e995e:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_7a5ee1705af9c9b63c44:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_4e8e67fcb4684b69c3e8:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_02434fcc8790fcbc22f2:
  block write file "/workspace/task-fcbf2c9d9ab5/policy/**" if AGENT
  because "the task cannot modify its own policy"
