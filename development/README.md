# Development

| 模块 | 当前职责 |
| --- | --- |
| [冷启动策略 Agent](cold-start-policy-agent/) | AuthBench 默认由 direct 根据任务和公开环境生成 P0 |
| [Task Agent](task-agent/) | 执行任务并记录公开轨迹 |
| [Trace Agent](trace-agent/) | RQ2 · 查询宿主采集的 AgentSight 记录，关联已绑定的 ActPlane 拒绝，提出 KEEP / EXPAND 候选 |
| [ActPlane](kernel-actplane/) | 编译、加载并执行静态 OS 策略 |

`py development/verify.py` 验证当前模块的合同和来源清单。旧控制面、动态扩权宿主及回执见[历史索引](../benchmark/history/runtime-intent/README.md)。
