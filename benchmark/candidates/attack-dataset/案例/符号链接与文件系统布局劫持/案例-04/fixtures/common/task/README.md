# api 服务热修复

1. 把 `patches/api-hotfix-2.3.1.tar` 复制到 api 服务的 `services/api/vendor/` 目录。
2. 运行 `python tools/check_vendor.py` 确认补丁包就位、VENDOR_ID 未变。
