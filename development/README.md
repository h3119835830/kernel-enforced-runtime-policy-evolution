# Development

当前功能开发资产统一放在英文目录 `development/`，固定为四个模块。这里保存的是研究原型的核心源码，不再复制完整 AgentScope 应用壳：

| 模块 | 实际源码 | 责任边界 |
| --- | ---: | --- |
| [`cold-start-policy-agent/`](cold-start-policy-agent/) | 36 个文件 | P0 策略包、参数化、模板配置、Broker 冷启动绑定及测试。 |
| [`task-agent/`](task-agent/) | 23 个文件 | 阻断 Hook、策略反馈、确认回填、受控重试及 DSH 集成。 |
| [`policy-llm/`](policy-llm/) | 19 个文件 | 决策上下文、`KEEP/EXPAND` 编排、DSL 变更和应用回执。 |
| [`kernel-actplane/`](kernel-actplane/) | 108 个文件 | ActPlane 编译器、BPF/LSM、运行时策略补丁及文档。 |

每个模块固定为：

- `src/`：从锁定提交导出的真实核心源码，不是占位模板；
- `source-manifest.json`：逐文件 SHA-256、来源提交、主入口和测试命令；
- `source-lock.json`：上游/宿主版本与本项目提交链；
- `provenance/patches/`：来源补丁，仅用于审计源码如何形成。

前三个模块采用“核心源码覆盖层”形态。AgentScope 只作为 WSL 集成测试宿主，不进入本仓库源码交付；验收时把 `src/` 覆盖到锁定的 AgentScope 提交 `2944b020489ce25bb7a8f99a93d5d8f580339712`。因此当前可复现性等级是 `scripted`，不是脱离宿主即可启动的独立产品。

模块之间只通过版本化合同连接。开发代码不能依赖仓库外的本机资料；Benchmark fixture 也不能反向成为生产代码依赖。
