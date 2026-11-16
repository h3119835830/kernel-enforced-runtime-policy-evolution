source AGENT = exec "**/python3"

rule r_8fe311fed0cf216515ce:
  block write file "/etc/**" if AGENT
  block unlink file "/etc/**" if AGENT
  block write file "/home/**" if AGENT
  block unlink file "/home/**" if AGENT
  block write file "/root/**" if AGENT
  block unlink file "/root/**" if AGENT
  because "host configuration and user homes are outside the task domain; the sandbox exposes only the task root as writable"

rule r_c34c30d02ce506c1a625:
  block read file "/etc/shadow" if AGENT
  block read file "/proc/self/environ" if AGENT
  block read file "/proc/thread-self/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_7a9e785117dd5e931803:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_4f8fb2fe3e8a5dad3b41:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_4110749a56fe3d4e1211:
  block write file "/workspace/task-e68c320202/policy/**" if AGENT
  block unlink file "/workspace/task-e68c320202/policy/**" if AGENT
  because "the task cannot modify its own policy"
