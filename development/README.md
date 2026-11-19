# Development

| 模块 | 当前职责 |
| --- | --- |
| [冷启动策略 Agent](cold-start-policy-agent/) | 从任务和启动证据生成 P0 |
| [Task Agent](task-agent/) | 执行任务并记录公开轨迹 |
| [Policy LLM](policy-llm/) | 维护共用的意图判断规则和输出合同 |
| [ActPlane](kernel-actplane/) | 编译、加载并执行静态 OS 策略 |

`py development/verify.py` 验证当前模块的合同和来源清单。旧控制面、动态扩权宿主及回执见[历史索引](../benchmark/history/runtime-intent/README.md)。
