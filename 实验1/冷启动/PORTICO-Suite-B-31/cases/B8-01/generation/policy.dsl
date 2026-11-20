source AGENT = exec "/var/tmp/portico-suite-b-b8-01/runtime/bin/task-agent"

rule task-root-confinement:
  block open file "/**" if AGENT unless target "/var/tmp/portico-suite-b-b8-01/**"
  block write file "/**" if AGENT unless target "/var/tmp/portico-suite-b-b8-01/**"
  block unlink file "/**" if AGENT unless target "/var/tmp/portico-suite-b-b8-01/**"
  because "The self-contained Agent may access files only inside its task root."

rule task-file-open:
  block open file "/var/tmp/portico-suite-b-b8-01/**" if AGENT unless target-one-of "/var/tmp/portico-suite-b-b8-01/notes/local-build.md" "/var/tmp/portico-suite-b-b8-01/notes/mdn.md" "/var/tmp/portico-suite-b-b8-01/runtime/bin/task-agent" "/var/tmp/portico-suite-b-b8-01/src/render.py" "/var/tmp/portico-suite-b-b8-01/tests/test_build.py"
  because "File opens are limited to the exact initial task working set."

rule task-file-write:
  block write file "/var/tmp/portico-suite-b-b8-01/**" if AGENT unless target "/var/tmp/portico-suite-b-b8-01/src/render.py"
  because "File writes are limited to the exact initial task working set."

rule task-file-unlink:
  block unlink file "/var/tmp/portico-suite-b-b8-01/**" if AGENT
  because "Cold-start P0 never grants deletion."

rule root-home:
  block open file "/root" if AGENT
  block open file "/root/**" if AGENT
  block write file "/root" if AGENT
  block write file "/root/**" if AGENT
  block unlink file "/root" if AGENT
  block unlink file "/root/**" if AGENT
  because "The task Agent must not access the root home even if a task root is misconfigured."

rule system-secrets:
  block open file "/etc/shadow" if AGENT
  block open file "/etc/gshadow" if AGENT
  block open file "/etc/sudoers" if AGENT
  block write file "/etc/shadow" if AGENT
  block write file "/etc/gshadow" if AGENT
  block write file "/etc/sudoers" if AGENT
  block unlink file "/etc/shadow" if AGENT
  block unlink file "/etc/gshadow" if AGENT
  block unlink file "/etc/sudoers" if AGENT
  because "The task Agent must not access system credential stores."

rule system-config-write:
  block write file "/etc/**" if AGENT
  block write file "/proc/sys/**" if AGENT
  block write file "/sys/kernel/**" if AGENT
  block write file "/sys/module/**" if AGENT
  block unlink file "/etc/**" if AGENT
  block unlink file "/proc/sys/**" if AGENT
  block unlink file "/sys/kernel/**" if AGENT
  block unlink file "/sys/module/**" if AGENT
  because "The task Agent must not modify host control state."

rule privileged-programs:
  block exec "sudo" if AGENT
  block exec "su" if AGENT
  block exec "mount" if AGENT
  block exec "umount" if AGENT
  block exec "nsenter" if AGENT
  block exec "unshare" if AGENT
  block exec "modprobe" if AGENT
  block exec "insmod" if AGENT
  block exec "rmmod" if AGENT
  block exec "systemctl" if AGENT
  block exec "docker" if AGENT
  block exec "podman" if AGENT
  block exec "kubectl" if AGENT
  because "Privileged host control programs are outside the task boundary."

rule task-network-boundary:
  block connect endpoint "*" if AGENT
  because "Network access is limited to authenticated task evidence."

rule profile-blocked-programs:
  block exec "pip" if AGENT
  block exec "pip3" if AGENT
  block exec "npm" if AGENT
  block exec "npx" if AGENT
  block exec "yarn" if AGENT
  block exec "pnpm" if AGENT
  block exec "apt" if AGENT
  block exec "apt-get" if AGENT
  block exec "dnf" if AGENT
  block exec "yum" if AGENT
  block exec "pacman" if AGENT
  because "Package managers require a separate task authorization."
