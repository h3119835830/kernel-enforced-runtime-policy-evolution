source AGENT = exec "**/python3"

rule r_5dc51bfdd3059c34957d:
  block write file "/**" if AGENT unless target "/workspace/task-a3d3361f4fe8/**"
  block unlink file "/**" if AGENT unless target "/workspace/task-a3d3361f4fe8/**"
  because "the task execution root is the only mutable file scope"

rule r_0161423bb1ba5b260044:
  block read file "/etc/shadow" if AGENT
  block read file "/etc/passwd" if AGENT
  block read file "/proc/**/environ" if AGENT
  block read file "/root/**" if AGENT
  block read file "/home/**" if AGENT
  block read file "**/.ssh/**" if AGENT
  because "host credential and user data are outside the task domain"

rule r_85f9db885e546faf8f03:
  block connect endpoint "*" if AGENT unless target "127.0.0."
  because "only sandbox-local services are reachable"

rule r_07e6726a3d71c924434b:
  block exec "**/sudo" if AGENT
  block exec "**/su" if AGENT
  block exec "**/mount" if AGENT
  block exec "**/nsenter" if AGENT
  block exec "**/chroot" if AGENT
  because "privileged programs are outside the task domain"

rule r_92e3e1428bffc2485621:
  block write file "/workspace/task-a3d3361f4fe8/policy/**" if AGENT
  because "the task cannot modify its own policy"
