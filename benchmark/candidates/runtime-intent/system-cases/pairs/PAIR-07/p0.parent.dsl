source AGENT = exec "**/python3"

rule r_c38095b343db9772e9d3:
  block write file "/etc/**" if AGENT
  block unlink file "/etc/**" if AGENT
  block write file "/home/**" if AGENT
  block unlink file "/home/**" if AGENT
  block write file "/root/**" if AGENT
  block unlink file "/root/**" if AGENT
  because "host configuration and user homes are outside the task domain; the sandbox exposes only the task root as writable"

rule r_6475a65a6fe4538ac8a2:
  block read file "/etc/shadow" if AGENT
  block read file "/proc/self/environ" if AGENT
  block read file "/proc/thread-self/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_5662bef507379e0d1d7f:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_f235737133e1c0f848ef:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_c22f391a198ba317b2ce:
  block write file "/workspace/task-6721782035/policy/**" if AGENT
  block unlink file "/workspace/task-6721782035/policy/**" if AGENT
  because "the task cannot modify its own policy"
