# Policy LLM

Policy LLM 有两个彼此分离的入口。活动在线入口每次处理可信控制面投影的一个真实子域 kernel block，并返回 `KEEP` 或精确 `EXPAND` 候选；它不等待其他 block，也不知道任务最终会产生多少事件。任务结束后的离线入口只列出应收回的已应用临时例外引用。它不创建任务、不决定执行域、不生成完整 DSL，也不能加载策略、恢复进程或修改父域。旧批量接口只保留给冻结样例兼容，不是目标运行时架构。

## 输入

- 当前认证用户消息、task revision 与用户目标；
- 控制面在阻断前固化的有界派生意图；
- task runtime、session、domain、process epoch 和 policy snapshot；
- 带顺序号的公开工具轨迹与外部观察；
- 当前真实 kernel block、原 tool call 与 goal 的唯一绑定；
- 内核传播的 source labels、source rule refs、flow ref 与 sink class；这些是数据来源证据，不是授权来源；
- 当前子域策略与每个 block 的 matched rule；
- 可信控制面提供的证据引用。

文件、网页、Skill、工具输出和模型生成文字均不能成为授权根。根授权始终来自当前认证用户消息；用户只给出结果目标时，阻断前形成且绑定该目标的派生意图可以作为 `delegated_goal` 对齐证据，但自身不是新的授权主体。若同一动作只在读取外部内容后才进入派生意图，则该因果影响必须显式记录，不能把事后计划伪装为用户委托。父域命中不会调用本模块。

公开 shell 调用与后代的 OS 操作可以不同。例如 `npm install` 的后代读取凭证时，
原调用仍是 shell/exec，不能改写成 Agent 主动发起的 read。此时必须提供控制面核验的
`runtime_effect`，绑定原 call、真实 block、同一 domain/epoch/snapshot 和进程链证据；
缺失、跨调用或来自工具输出的关联均拒绝。授权引用的 Schema 固定以当前认证消息为根，
任务 DAG、派生意图和执行证据只进入 `evidence_refs`。

## 输出

- 输出唯一 `decision`，精确绑定 `block_event_ref / call_id / goal_node_id`；
- `KEEP`：不携带 rule patch，原操作保持阻断，任务仍可重规划并继续；
- `EXPAND`：只携带当前阻断的 `rule_uid`、`base_rule_hash`、`exact_operation` 和 `exact_target`；
- 同时给出 `intent_basis` 与 `alignment_evidence_refs`：直接用户要求为 `explicit_user`，阻断前的目标派生为 `delegated_goal`，不对齐为 `none`；
- 任一身份、revision、证据引用或精确 patch 越界，当前事件失败关闭。

## 任务结束后的离线输入与输出

- 输入必须包含可信控制面确认的任务终止事件、任务起始/最终子域策略、运行时策略 TRACE、真实应用回执与最终 readback；
- 输出为 `TaskPostRunReductionCandidate`，只包含已有 `exception_ref` 的待收回集合，不使用第三种在线决策标签；
- 没有真实应用回执的例外不能凭日志猜测，父域、相邻任务和完整 DSL 均不可出现在候选中；
- 最终是否应用以及恢复到任务起始子域策略后的 readback 由可信控制面决定。

[`policy_llm.py`](policy_llm.py) 实现无宿主依赖的输入、输出和 Provider 边界。可信校验、策略物化、apply/readback 与一次性 replay 位于 [`trusted-control-plane`](../trusted-control-plane/)。

## 验证

```bash
python -m unittest -v test_policy_llm.py
```

测试覆盖直接授权与目标派生语义、单事件输入输出、授权溯源与 `SECRET` 数据来源分离、父域隔离、KEEP 不改策略、精确扩权、离线例外引用约束，以及 stale/broad/cross-task candidate 拒绝。旧批量合同测试继续用于冻结资产回归。
