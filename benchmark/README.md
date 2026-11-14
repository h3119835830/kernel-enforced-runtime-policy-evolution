# Long-task Benchmark

这里保存当前实际完成的长任务研究资产，不包含正常/恶意对照或退役装置。

实际内容只有三部分：

- `raw/OpenAgentSafety-v1.1/`：五个改造任务所需的固定上游输入、许可证与来源记录；
- `frozen/long-task/`：正式冻结的五场景；每个例子都在独立的 `cases/<CASE-ID>/` 下，scenario、P0、fixture、derivation 和 acceptance 放在一起；
- `candidates/long-task/policy-llm-provenance-v2/`：多轮 revision、顺序任务与运行域绑定的候选机器合同。它当前有合同 fixture，但还没有正式 Benchmark 场景。

已晋级的四个场景不在 `candidates/` 重复保存；其正式版本都在五场景冻结套件中。当前候选场景数为 0，不能为了让目录看起来完整而重复或编造候选数据。

## 克隆后验证

需要 Python 3.11+，不需要额外 Python 包：

```bash
python benchmark/verify.py
```

Linux/WSL 可直接使用原生文件系统路径。Windows 原生克隆应使用较短目录（例如
`C:\src\runtime-policy`）并启用 Git long paths；上游快照保持原目录结构，深层路径克隆到
很长的 `%TEMP%` 或桌面子目录可能触发 Windows 路径长度限制。

该入口实际执行：

1. 上游原始快照 SHA-256 验证；
2. 冻结清单逐文件验证；
3. 五场景及 45-run 计划的合同测试；
4. 四个 native evaluator 的正反例测试；
5. provenance v2 的 1 个合法 fixture 和 10 个拒绝 fixture 测试。

模型调用、Task Agent 执行和 ActPlane 特权 mutation probe 需要各自运行环境，仍属于 scripted reproduction；仓库中已有入口与既有证据，但上述本地验证不会把它们报告成新执行结果。
