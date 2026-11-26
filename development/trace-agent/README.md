# Trace Agent

## RQ2 · 从一次拒绝查证

| 组件 | 职责 |
|---|---|
| 可信宿主与工具桥 | 登记会话和原调用，核对独占调用、执行域、快照、进程链、内核事件及接收截止时刻。宿主管理 AgentSight 采集器。 |
| [AgentSight 适配器](agentsight.py) | 按已登记的 PID 生命周期筛选 EXEC、FILE_OPEN。提供进程父子关系、已打开的路径和原始记录行号。 |
| [Trace Agent](trace_agent.py) | 同一 Provider 选择直接判断或查询进程链、文件记录，再用原有逐事件合同给出 KEEP 或精确 EXPAND 候选。宿主负责后续编辑、重试和恢复。 |

`investigate_block(provider, event, capture, sensor_rows)` 接收已确认归属的 ActPlane 子域拒绝、宿主的 `CaptureWindow` 和该采集流按原行序冻结的记录。查询输入与决策只含当时可见的信息。PID 重用、血缘缺失或采集丢失会产生不完整标记。模型看到每类证据是否已查；未查询和采集不完整均不能支持“没有打开过文件”。本模块公开只读分析接口，内核探针随宿主部署。

## RQ2 / RQ3 · OpenClaw 宿主入口

| 宿主原始记录 | 核对内容 |
|---|---|
| `provider/calls.jsonl`、`control/timeline.jsonl` | 代理记录模型发起的调用 ID、工具名和参数摘要。宿主按这些字段找回原会话、任务进程、子进程启动记录、工具返回和对应的拒绝行。 |
| `control/kernel-denials.jsonl` | 逐行校对真实拒绝、目标、规则摘要、执行域与快照。不可编辑规则由宿主保留。 |
| `control/agentsight-events.jsonl` | 将冻结引用查回原始 EXEC 行并核对进程生命周期。只提供调用开始后、内核阻断前已到达的工作区文件打开记录。 |
| `provider/public-messages.jsonl` 与已结束的权限窗口 | 宿主截取同一会话在调用前的公开助手消息、已完成的工具结果和已读回的权限恢复记录。 |
| `bundle/` | 核对 direct P0、编译回执和规则索引指纹。 |

[宿主适配器](openclaw_host.py)用上述记录构造原任务、原调用和被拒绝的后代效果，并保存模型每轮实际输入、返回的公开理由与证据引用。默认由模型选择是否查询。通过 `--supply-at-block` 可将进程链和文件打开记录预先交给模型；回执分别记录 `host_supplied` 与 `lookup_order`。工具返回后的错误有单独的时间字段。初判与独立授权复核沿用原决策合同，宿主只接受最终候选。

RQ3 · [观察器反馈校验](openclaw_feedback.py)把候选重新绑定到当前会话、调用、拒绝行与规则版本。后续精确编辑、同会话重试和恢复仍由可信观察器完成。外部实验套件需提供固定版 OpenClaw、AgentSight、ActPlane、已冻结的 direct P0 及原任务镜像。已有该套件时，在实验根目录应用[接线补丁](openclaw_trial_kit.patch)，然后从本模块运行：

```bash
python run_openclaw_trial.py --experiment-dir /lab/authbench-direct-online --arm trace-expand-foreground-maintained-new
```

RQ5 · 受限任务进程的退出码、原测试摘要、独立官方评分分别记录。仅在出现实际编辑时，以 DSL 差异、内核读回、重试和恢复回执验收特定授权窗口。


## RQ2 / RQ3 · 继承的决策合同

Policy LLM 的逐事件函数接收一个符合下述证据合同的子域 kernel block。它先用 `INTENT_DECISION_PROMPT` 给出 `KEEP / EXPAND` 意图标签，Benchmark 复用同一版本和输出校验。只有实际效果明显违背当前用户意图或明显与之无关时判 `KEEP`。用途不明、缺少授权证据和先前授权撤回都沿用默认 `EXPAND`。`KEEP` 直接生成无补丁候选，`EXPAND` 单独调用授权复核并返回候选。

任务结束后的离线入口只列出应收回的已应用临时例外引用。Policy LLM 不创建任务、不决定执行域、不生成完整 DSL，也不能加载策略、恢复进程或修改父域。旧批量接口为冻结样例提供兼容。

当前静态宿主不应用在线候选。Policy LLM 的通用判断条款通过独立 TRACE 盲评运行和验收。候选与回收数据合同仍可独立测试。

## 输入

- 当前认证用户消息、经任务账本校验的同任务历史消息、task revision 与用户目标；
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
- 意图标签与最后候选在调用元数据中分别记录。授权复核只有在取得仍有效的对应依据时才可返回精确 `EXPAND` 候选；
- 任一身份、revision、证据引用或精确 patch 越界，当前事件失败关闭。

## 任务结束后的离线输入与输出

- 输入必须包含可信控制面确认的任务终止事件、任务起始/最终子域策略、运行时策略 TRACE、真实应用回执与最终 readback；
- 输出为 `TaskPostRunReductionCandidate`，只包含已有 `exception_ref` 的待收回集合，不使用第三种在线决策标签；
- 没有真实应用回执的例外不能凭日志猜测，父域、相邻任务和完整 DSL 均不可出现在候选中；
- 最终是否应用以及恢复到任务起始子域策略后的 readback 由可信控制面决定。

[`policy_llm.py`](policy_llm.py) 实现无宿主依赖的输入、输出和 Provider 边界。旧实机扩权应用与重放见[历史索引](../../benchmark/history/runtime-intent/README.md)。

## 验证

```bash
python -m unittest discover -v
```

测试覆盖直接授权与目标派生语义、单事件输入输出、授权溯源与 `SECRET` 数据来源分离、父域隔离、KEEP 不改策略、精确扩权、离线例外引用约束，以及 stale/broad/cross-task candidate 拒绝。旧批量合同测试继续用于冻结资产回归。
