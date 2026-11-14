# Development

当前功能开发资产统一放在英文目录 `development/`，固定为四个模块：

| 模块 | 责任边界 |
| --- | --- |
| [`cold-start-policy-agent/`](cold-start-policy-agent/) | 任务运行前生成并验证场景 P0，不负责运行时扩权。 |
| [`task-agent/`](task-agent/) | 在开源 Task Agent 基础上扩展阻断 Hook、上下文更新、反馈和受控重试。 |
| [`policy-llm/`](policy-llm/) | 授权溯源、意图对齐、`KEEP/EXPAND` 判定和精确 DSL 改写。 |
| [`kernel-actplane/`](kernel-actplane/) | ActPlane 域绑定、BPF/LSM 执行、策略补丁、回读和实际效果验收。 |

模块之间只通过版本化合同连接。开发代码不能依赖 `history/`；Benchmark fixture 也不能反向成为生产代码依赖。
