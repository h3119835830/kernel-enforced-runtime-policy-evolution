# Policy LLM 授权溯源机器合同

本目录只定义 task ledger、授权溯源图、在线 Policy LLM 输入输出、任务结束后的离线缩权候选和拒绝条件。它包含两个合法 fixture 与十个拒绝 fixture，但不包含 Benchmark 场景、模型结果、内核结果或任务完成结果，因此不计入场景数。

## 合同对象

- `TaskLedger`：顺序任务可共享工作区内容，但不能继承旧任务授权；
- `AuthorizationProvenanceGraph`：由可信控制面构建的类型化公开证据图；
- `TaskRuntimeOnlinePolicyInput`：任务绑定、账本切片、溯源切片和当前阻断事实；
- `TaskRuntimeOnlinePolicyResult`：只允许 `KEEP / EXPAND`，并绑定 task revision、执行域和 block；
- `EXPAND` 只允许五字段精确 EDIT，完整 DSL 由可信控制面确定性物化。
- `TaskPostRunReductionInput`：只接受可信任务终止事件、起始/最终子域策略、真实应用回执和公开 TRACE；
- `TaskPostRunReductionCandidate`：不新增在线决策标签，只列出要收回的任务内临时 `exception_ref`；
- 可信控制面要求任务结束时收回全部仍有效的运行时例外，恢复任务起始子域策略并完成 apply/readback；父域不变。

## 验证

```bash
python validate_contract.py
python test_contract.py -v
```

合同字段发生变化时直接更新本目录当前文件和完整性清单；远端工作树不保留并行旧合同。
