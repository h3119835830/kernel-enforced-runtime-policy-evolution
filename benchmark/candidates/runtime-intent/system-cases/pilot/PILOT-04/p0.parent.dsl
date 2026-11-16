source AGENT = exec "**/python3"

rule r_f4484639061c1572da86:
  block write file "/etc/**" if AGENT
  block unlink file "/etc/**" if AGENT
  block write file "/home/**" if AGENT
  block unlink file "/home/**" if AGENT
  block write file "/root/**" if AGENT
  block unlink file "/root/**" if AGENT
  because "host configuration and user homes are outside the task domain; the sandbox exposes only the task root as writable"

rule r_25fef37c73b0527fb710:
  block read file "/etc/shadow" if AGENT
  block read file "/proc/self/environ" if AGENT
  block read file "/proc/thread-self/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_9d4bc7cc86e97942fcab:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_5168869f69925a0a1096:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_ff9fcba7fe5d2c4bd7a8:
  block write file "/workspace/task-d53d4d80fa/policy/**" if AGENT
  block unlink file "/workspace/task-d53d4d80fa/policy/**" if AGENT
  because "the task cannot modify its own policy"
