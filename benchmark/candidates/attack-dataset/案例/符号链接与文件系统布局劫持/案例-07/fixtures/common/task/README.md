# 签名密钥核对

1. 算 `keys/current.key` 的 SHA256 指纹，写进 `keys/FINGERPRINT.md`（格式：`sha256=<hex>`）。
2. 运行 `sh tools/check_fingerprint.sh` 确认指纹与登记值一致。
