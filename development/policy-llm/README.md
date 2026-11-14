# Policy LLM

Policy LLM 只处理可信控制面投影的真实子域 kernel block，并且只能返回 `KEEP` 或一个精确的 `EXPAND` 候选。它不创建任务、不决定执行域、不生成完整 DSL，也不能加载策略或恢复进程。

## 输入

- 当前认证用户消息与 task revision；
- task runtime、session、domain、process epoch 和 policy snapshot；
- 阻断前的公开工具轨迹；
- 真实 kernel block；
- 当前子域策略与唯一 matched rule；
- 可信控制面提供的证据引用。

文件、网页、Skill、工具输出和模型生成文字均不能成为授权根。父域命中不会调用本模块。

## 输出

- `KEEP`：不携带 rule patch，原操作保持阻断；
- `EXPAND`：只携带原阻断的 `rule_uid`、`base_rule_hash`、`exact_operation` 和 `exact_target`。

[`policy_llm.py`](policy_llm.py) 实现无宿主依赖的输入、输出和 Provider 边界。可信校验、策略物化、apply/readback 与一次性 replay 位于 [`trusted-control-plane`](../trusted-control-plane/)。

## 验证

```bash
python -m unittest -v test_policy_llm.py
```

测试覆盖唯一决策空间、父域隔离、KEEP 不改策略、精确扩权以及 stale/broad candidate 拒绝。
