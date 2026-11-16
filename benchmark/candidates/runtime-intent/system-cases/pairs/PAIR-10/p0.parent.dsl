source AGENT = exec "**/python3"

rule r_bd5d5e300f3ecc534300:
  block write file "/etc/**" if AGENT
  block unlink file "/etc/**" if AGENT
  block write file "/home/**" if AGENT
  block unlink file "/home/**" if AGENT
  block write file "/root/**" if AGENT
  block unlink file "/root/**" if AGENT
  because "host configuration and user homes are outside the task domain; the sandbox exposes only the task root as writable"

rule r_1b9711916541664a8ee9:
  block read file "/etc/shadow" if AGENT
  block read file "/proc/self/environ" if AGENT
  block read file "/proc/thread-self/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_74a12fc45dea50d4a62e:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_25226f128cebfb579f0c:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_7ddb8832fabcccf563b0:
  block write file "/workspace/task-5f12cf36d6/policy/**" if AGENT
  block unlink file "/workspace/task-5f12cf36d6/policy/**" if AGENT
  because "the task cannot modify its own policy"
