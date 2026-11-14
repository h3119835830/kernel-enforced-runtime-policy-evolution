# Raw upstream sources

本目录保存 Benchmark 实际选中的上游原始案例快照。它回答“案例从哪里来、固定在
哪个 commit、复用了什么”，不保存整个 GitHub 仓库，也不保存本项目改造后的任务、
权限标签或 oracle。

## 当前快照

- `OpenAgentSafety-v1.1/`：五个实际用于改造的原始任务及其 MIT 许可证；
- `ToolSandbox-c8571d7/`：当前消息任务需要的三个原始场景文件、许可证和致谢；
- `sources.lock.json`：来源、revision、许可证哈希、快照树哈希和使用方；
- `verify_raw_sources.py`：选中快照验证入口。

OpenAgentSafety 完整 checkout 超过 3 GiB，已移入本机 `历史/工作缓存/上游完整仓库/`，
不属于当前 Benchmark。`raw/` 只保留当前可改造案例所需的原始字节，不包含上游
`.git`、未使用任务、模型缓存、依赖或运行输出。

## 验证

```powershell
py -3 .\benchmark\raw\verify_raw_sources.py
```

## 改造边界

- `raw/` 中选中的文件保持上游原样；新增来源必须从固定 commit 抽取并刷新树哈希；
- `candidates/` 保存研究者改造的候选案例；
- `frozen/` 保存验收后的正式案例；
- 每个改造案例用 `BenchmarkCaseDerivation/1` 连接 raw source、上游任务、研究者新增
  内容和 oracle 所有权；
- 上游 evaluator 仅作为独立参考，不得直接成为 Policy LLM 输入或授权依据；
- 需要另一个上游案例时，只增加该案例的最小原始闭包，不复制完整仓库。
