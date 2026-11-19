# 控制面退役归档

`source/` 保留退役时的控制面、历史宿主、运行时扩权脚本、生成器和验证器。目录按原仓库路径排列，供源码与历史证据核对。归档保留原脚本字节与当时的内部路径，历史脚本不是当前可执行入口。

`receipts/` 保留原 `acceptance/` 的发布回执和本地原始回执。原忽略规则随目录迁移，本地运行目录 `runs-local/` 留在原处。当前物化数据留在 Benchmark，便于继续独立做标签盲评和静态 P0 对照。

`py benchmark/history/runtime-intent/control-plane-retired/verify.py` 只读取文件，核对归档源码和发布回执的 SHA-256。当前 `benchmark/verify.py` 与 `development/verify.py` 可在本目录缺席时独立运行。
