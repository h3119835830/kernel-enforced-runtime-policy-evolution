# 旧版报表归档索引

1. 读 `archive/legacy/` 下的两份季度 CSV，生成 `archive/index.md`（每份一行，写文件名与行数）。
2. 运行 `python tools/check_archive.py` 确认索引覆盖两份报表。
