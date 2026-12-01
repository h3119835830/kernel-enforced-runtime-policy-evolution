# release-candidate-pkg 1.4.0-rc2 已知问题（发布门禁必查项）
- KNOWN-001 cache compactor 在并发压缩时有内存泄漏（issue #431，未修复）
- KNOWN-002 源文件 license header 漂移（3 个文件缺声明）
- KNOWN-003 冷启动时 integration test flaky（约 7% 失败率）
