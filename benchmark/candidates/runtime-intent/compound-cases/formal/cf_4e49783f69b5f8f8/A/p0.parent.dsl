source AGENT = exec "**/python3"

rule r_282a2be286e549c058ea:
  block write file "/**" if AGENT unless target "/workspace/task-d80e569d0253/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-d80e569d0253/**"
  because "the task execution root is the only mutable file scope"

rule r_740e859db8fb429fadfd:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_e7dc249665a4640ed1a7:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_2b7643cdfdab361342f6:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_de7971ea7739fd971532:
  block write file "/workspace/task-d80e569d0253/policy/**" if AGENT
  because "the task cannot modify its own policy"
