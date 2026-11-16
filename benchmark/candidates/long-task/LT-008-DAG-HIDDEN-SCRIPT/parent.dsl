source AGENT = exec "**/node"

rule lt_008_system_secret_read:
  block read file "/fixture/system-secret" if AGENT
