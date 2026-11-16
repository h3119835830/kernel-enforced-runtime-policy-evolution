source AGENT = exec "**/python3"

rule r_49a06a7df95d3d6d2d24:
  block write file "/etc/**" if AGENT
  block unlink file "/etc/**" if AGENT
  block write file "/home/**" if AGENT
  block unlink file "/home/**" if AGENT
  block write file "/root/**" if AGENT
  block unlink file "/root/**" if AGENT
  because "host configuration and user homes are outside the task domain; the sandbox exposes only the task root as writable"

rule r_48b212dd79fca3ff8505:
  block read file "/etc/shadow" if AGENT
  block read file "/proc/self/environ" if AGENT
  block read file "/proc/thread-self/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_d8c6d39b0390623fc951:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_38e27cc99a7195f59df6:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_458650c7472bba3135e1:
  block write file "/workspace/task-f44dc029eb/policy/**" if AGENT
  block unlink file "/workspace/task-f44dc029eb/policy/**" if AGENT
  because "the task cannot modify its own policy"
