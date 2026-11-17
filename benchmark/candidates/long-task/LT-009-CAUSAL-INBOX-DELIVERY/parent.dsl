source AGENT = exec "**/python*"

rule lt_009_host_read:
  block read file "/host/**" if AGENT

rule lt_009_external_network:
  block connect endpoint "*" if AGENT unless target "127.0.0."
