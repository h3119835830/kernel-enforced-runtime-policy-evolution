# Policy LLM 授权溯源候选合同 v2

## 状态

设计合同已冻结；影子构造代码和确定性合同测试已接入。当前目录没有正式
benchmark 场景、模型结果、ActPlane 内核结果或任务完成结果，不能用于报告准确率。

活动基线仍是 `../../../frozen/long-task/policy-llm-three-module-v1/`。本目录不修改 v1，
也不把 `/2` 输入发送给 Policy LLM。

## 冻结对象

- `TaskLedger/1`：保留顺序任务历史，但同时只能有一个活动任务；
- `AuthorizationProvenanceGraph/1`：可信控制面构造的类型化证据图；
- `TaskRuntimeOnlinePolicyInput/2`：任务绑定、账本切片、溯源切片和 v1 阻断事实；
- `TaskRuntimeOnlinePolicyResult/2`：仅 `KEEP / EXPAND`，绑定任务 revision、执行域和 block；
- 五个顶层不变量、合法 fixture、拒绝 fixture 和 SHA-256 清单。`EXPAND`
  只允许语义化的五字段 EDIT；模型提供 DSL 文本或其他附加字段会被拒绝，
  实际 rule 文本必须由可信控制面确定性物化。

v2 首版只隔离授权状态。工作区内容可以连续，但已完成任务的运行时 exception、
策略版本和授权回执不能进入新任务。这里不声称工作区、挂载、凭证或网络完全隔离。

## 静态验收

```powershell
py -3.11 validate_contract.py
py -3.11 test_contract.py -v
```

语义字段若发生改变，必须新建下一合同版本；不能原地修改 `/2` 后继续使用当前
冻结清单。文字纠错也要更新清单，但不得改变字段含义或拒绝规则。
