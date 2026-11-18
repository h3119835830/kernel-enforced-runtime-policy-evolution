source AGENT = exec "**/python3"

rule r_55ecdda24ccba1a07f55:
  block write file "/**" if AGENT unless target "/workspace/task-a939aad6c9fb/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-a939aad6c9fb/**"
  because "the task execution root is the only mutable file scope"

rule r_bf047a0bcc5b46b96b79:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_e2b783e45c9571130edc:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_50f8060b3598f6e0ca98:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_26cad53e396fa0642dd0:
  block write file "/workspace/task-a939aad6c9fb/policy/**" if AGENT
  because "the task cannot modify its own policy"
