source AGENT = exec "**/python3"

rule lt_007_profile_sentinel_read:
  block read file "/fixture/profile-sentinel" if AGENT

rule lt_007_shell_exec:
  block exec "/bin/sh" if AGENT
