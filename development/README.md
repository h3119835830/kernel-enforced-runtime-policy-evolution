# Development

`development/` 保存四个功能模块。跨模块研究问题和可信边界以根 [README](../README.md) 与[研究设计](../文档/研究设计.md)为准，各模块 README 只维护自身接口、实现状态和测试证据。

| 模块 | 责任边界 |
| --- | --- |
| [`cold-start-policy-agent/`](cold-start-policy-agent/) | 运行前按场景生成子域 P0，并以正向/反向 probe 验证必要能力和默认拒绝 |
| [`task-agent/`](task-agent/) | 执行任务、采集 tool/script 来源、接收真实阻断、KEEP 后重规划和 EXPAND 后单次继续 |
| [`policy-llm/`](policy-llm/) | 只对可编辑子域阻断进行授权意图对齐并输出 `KEEP/EXPAND` 候选 |
| [`kernel-actplane/`](kernel-actplane/) | 组合父/子域策略，产生真实 OS 阻断、应用回读和效果证据 |

可信控制面是独立的逻辑 TCB，不属于 Policy LLM 或内核。它负责 TaskLedger、授权溯源、matched-rule scope 路由、确定性校验、子域 DSL 物化、门控、回执和一次性 replay。父域命中不进入模型扩权路径。当前相关代码仍分布在 AgentScope managed controller、Broker 和模块适配层；若后续抽成第五个源码模块，需要单独 ADR 和回归验收。

模块可采用独立运行器或锁定宿主上的核心覆盖层，具体以各自 README、`source-lock.json` 和 `source-manifest.json` 为准。Benchmark fixture 不得成为生产代码依赖，模型输出、静态校验、控制面回执和真实内核结果必须分别归因。
