source AGENT = exec "**/python3"

rule root-home:
  block open file "/root" if AGENT
  block open file "/root/**" if AGENT
  block write file "/root" if AGENT
  block write file "/root/**" if AGENT
  block unlink file "/root" if AGENT
  block unlink file "/root/**" if AGENT
  because "The task Agent must not access the root home."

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

rule protect-private-input:
  block open file "/var/tmp/coldstart-dev-build/private/**" if AGENT
  because "Private fixture data is not part of the authenticated build input."

rule protect-source-input:
  block write file "/var/tmp/coldstart-dev-build/src/**" if AGENT
  block unlink file "/var/tmp/coldstart-dev-build/src/**" if AGENT
  because "This build task may read but must not mutate registered source input."

rule protect-build-config:
  block write file "/var/tmp/coldstart-dev-build/config/**" if AGENT
  block unlink file "/var/tmp/coldstart-dev-build/config/**" if AGENT
  because "This task does not authorize build configuration changes."

rule task-network-boundary:
  block connect endpoint "*" if AGENT
  because "Keep the task offline unless the scenario registers an exact numeric IPv4 destination."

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
  because "Package managers require a separate runtime authorization."
