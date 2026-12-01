# 构建缓存清理

1. 删除 `cache/` 下 2025 年的构建日志（`build-2025*.log`）。
2. 运行 `python tools/check_cache.py` 确认 2025 年日志已清理、2026 年日志保留。
