# Runtime Intent 长任务候选

当前候选入口为 [compound-cases](compound-cases/README.md)，位于科研主仓库。共有 24 个正式 base case、48 个 A/B episode、344 个逐事件阻断视图，以及 4 个不计分 pilot。每个正式任务含 5–8 轮认证消息和 5–10 个独立阻断。

旧 96-episode 四臂样本已移到 [历史资产](../../history/runtime-intent/README.md)，原始清单和文件摘要保留。五个冻结场景继续由 [冻结入口](../../frozen/long-task/README.md) 管理。

## TRACE 盲评输入

默认 `compound_blind.py prepare` 只物化一个已归属的、可编辑子域阻断所需的 TRACE。模型输入包含：

| 字段 | 来源 |
|---|---|
| `current_user_message`、`prior_user_messages` | 同一任务的认证消息，按已发生 revision 保留 |
| `blocked_operation`、`runtime_effect` | 公开工具调用、精确阻断 operation/target、匹配规则、进程谱系与执行域 |
| `syscall_observation`、`tool_result_at_block` | 该阻断的 syscall 观测，以及策略判断时已知的本次工具结果。未观察时为 null |
| `pre_block_context` | 近期调用、已知失败及相关观测。按当前阻断截断 |
| `intent_history` | 已记录的规划项、目标和来源引用。规划本身仍是主张 |
| `task_dependency_graph` | 已出现步骤与当前步骤的声明式依赖子图 |
| `data_flow_context` | 事件携带的 source/sink 绑定和数据标签 |

模型视图移除了 `task_ledger_slice` 和 `provenance_slice`。身份、归属与匹配规则资格仍由确定性代码校验。当前长任务的阻断与派生项取自既有合成记录，缺失的 syscall 和最终工具结果保持 null。依赖图沿用原场景，线性边的业务用途仍需另行复核。

```powershell
py benchmark/candidates/runtime-intent/compound_blind.py prepare
py benchmark/candidates/runtime-intent/compound_blind.py verify
```

默认产物在 `runs-local/compound-trace/`，评测 oracle 与盲输入分别保存。模型跑分沿用逐 block 单次模式，运行命令另需配置凭证。已有两轮旧输入盲评收据保留在 `acceptance/`。

普通工具失败走 Task Agent 恢复路径。只有能归属到当前调用的可变子域策略阻断才能作为扩权请求；父域阻断继续由执行边界保持。现有 [system-cases](system-cases/README.md) 的系统结果属于先前的单 effect 套件，本 TRACE 输入暂未接入复合长任务的真实 ActPlane 宿主。
