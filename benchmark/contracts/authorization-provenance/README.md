# Policy LLM 授权溯源机器合同

本目录只定义 task ledger、授权溯源图、在线 Policy LLM 批量输入输出、任务结束后的离线缩权候选和拒绝条件。它包含两个合法 fixture 与十六个拒绝 fixture，但不包含 Benchmark 场景、模型结果、内核结果或任务完成结果，因此不计入场景数。

## 合同对象

- `TaskLedger`：顺序任务可共享工作区内容，但不能继承旧任务授权；账本可记录阻断前的结构化派生意图，但其权威固定为 `planner_candidate_not_authority`；
- `AuthorizationProvenanceGraph`：由可信控制面构建的类型化公开证据图，区分认证消息、任务目标、派生意图、外部观察、调用、runtime effect 与 kernel block，并保留因果顺序；
- `TaskRuntimeOnlinePolicyInput`：任务绑定、账本切片、溯源切片，以及同一提示词触发的 1–8 个有序阻断事实；
- `TaskRuntimeOnlinePolicyResult`：必须按输入顺序覆盖整批调用，每项只允许 `KEEP / EXPAND`，绑定 block、call 与 goal，并声明 `explicit_user / delegated_goal / none` 意图依据；
- 同批可以混合 `KEEP / EXPAND`；任一项缺失、重复、乱序或绑定错误均拒绝整批；
- 当前认证消息是根授权；阻断前且未受外部内容影响的目标派生可作为 `delegated_goal` 对齐证据，派生记录本身不能提升为授权根；
- `EXPAND` 只允许五字段精确 EDIT，完整 DSL 由可信控制面确定性物化；多个补丁必须作为一个原子 bundle 完成 apply/readback，每个放行调用各自取得一次性 replay lease。
- `TaskPostRunReductionInput`：只接受可信任务终止事件、起始/最终子域策略、真实应用回执和公开 TRACE；
- `TaskPostRunReductionCandidate`：不新增在线决策标签，只列出要收回的任务内临时 `exception_ref`；
- 可信控制面要求任务结束时收回全部仍有效的运行时例外，恢复任务起始子域策略并完成 apply/readback；父域不变。

## 验证

```bash
python validate_contract.py
python test_contract.py -v
```

合同字段发生变化时直接更新本目录当前文件和完整性清单；远端工作树不保留并行旧合同。
