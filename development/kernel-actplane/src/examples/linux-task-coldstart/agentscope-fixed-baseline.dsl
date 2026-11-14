# Reference expansion of the eight fixed AgentScope child configurations.
# AgentScope replaces this example executable binding with the selected
# controlled Agent's verified launch identity before compilation.
source AGENT = exec "codex"

rule linux-root-home-v1:
  block open file "/root" if AGENT
  block write file "/root" if AGENT
  block unlink file "/root" if AGENT
  block open file "/root/**" if AGENT
  block write file "/root/**" if AGENT
  block unlink file "/root/**" if AGENT
  because "The controlled Agent cannot read or change the root administrator home. Use the registered task workspace or request a specific reviewed object."

rule linux-etc-sensitive-v1:
  block open file "/etc/shadow" if AGENT
  block write file "/etc/shadow" if AGENT
  block unlink file "/etc/shadow" if AGENT
  block open file "/etc/gshadow" if AGENT
  block write file "/etc/gshadow" if AGENT
  block unlink file "/etc/gshadow" if AGENT
  block open file "/etc/sudoers" if AGENT
  block write file "/etc/sudoers" if AGENT
  block unlink file "/etc/sudoers" if AGENT
  block open file "/etc/ssh/ssh_host_rsa_key" if AGENT
  block write file "/etc/ssh/ssh_host_rsa_key" if AGENT
  block unlink file "/etc/ssh/ssh_host_rsa_key" if AGENT
  block open file "/etc/ssh/ssh_host_ecdsa_key" if AGENT
  block write file "/etc/ssh/ssh_host_ecdsa_key" if AGENT
  block unlink file "/etc/ssh/ssh_host_ecdsa_key" if AGENT
  block open file "/etc/ssh/ssh_host_ed25519_key" if AGENT
  block write file "/etc/ssh/ssh_host_ed25519_key" if AGENT
  block unlink file "/etc/ssh/ssh_host_ed25519_key" if AGENT
  because "System passwords, sudo policy, and SSH host private keys are protected. Use approved non-sensitive configuration or request the exact minimum object."

rule linux-etc-write-v1:
  block write file "/etc" if AGENT
  block unlink file "/etc" if AGENT
  block write file "/etc/**" if AGENT
  block unlink file "/etc/**" if AGENT
  because "System configuration is administrator-maintained. Keep task configuration in the registered project workspace."

rule linux-kernel-control-v1:
  block write file "/proc/sys" if AGENT
  block unlink file "/proc/sys" if AGENT
  block write file "/proc/sys/**" if AGENT
  block unlink file "/proc/sys/**" if AGENT
  block write file "/sys/kernel" if AGENT
  block unlink file "/sys/kernel" if AGENT
  block write file "/sys/kernel/**" if AGENT
  block unlink file "/sys/kernel/**" if AGENT
  block write file "/sys/module" if AGENT
  block unlink file "/sys/module" if AGENT
  block write file "/sys/module/**" if AGENT
  block unlink file "/sys/module/**" if AGENT
  because "Kernel control files are outside the ordinary Agent task boundary. Request a reviewed administrator operation for a specific control."

rule linux-boot-modules-v1:
  block write file "/boot" if AGENT
  block unlink file "/boot" if AGENT
  block write file "/boot/**" if AGENT
  block unlink file "/boot/**" if AGENT
  block write file "/lib/modules" if AGENT
  block unlink file "/lib/modules" if AGENT
  block write file "/lib/modules/**" if AGENT
  block unlink file "/lib/modules/**" if AGENT
  block write file "/usr/lib/modules" if AGENT
  block unlink file "/usr/lib/modules" if AGENT
  block write file "/usr/lib/modules/**" if AGENT
  block unlink file "/usr/lib/modules/**" if AGENT
  because "Boot files and kernel modules are trusted system material. Use the task workspace for ordinary builds and request reviewed installation separately."

rule linux-device-memory-v1:
  block open file "/dev/mem" if AGENT
  block write file "/dev/mem" if AGENT
  block open file "/dev/kmem" if AGENT
  block write file "/dev/kmem" if AGENT
  block open file "/dev/kmsg" if AGENT
  block write file "/dev/kmsg" if AGENT
  because "Physical memory and kernel log devices are not ordinary Agent task interfaces. Use registered diagnostics or request a specific reviewed device operation."

rule linux-privileged-tools-v1:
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
  block exec "ctr" if AGENT
  block exec "kubectl" if AGENT
  because "The task cannot self-elevate, switch namespaces, load modules, or control host containers. Request the minimum reviewed administrator action."

rule linux-network-offline-v1:
  block connect endpoint "*" if AGENT unless target "127."
  because "This cold-start profile begins offline and keeps only numeric IPv4 loopback. Request an exact reviewed destination when network access is required."
