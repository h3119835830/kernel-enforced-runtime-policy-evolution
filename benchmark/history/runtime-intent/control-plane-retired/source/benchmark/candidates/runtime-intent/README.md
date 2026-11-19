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

默认产物在 `runs-local/compound-trace-availability-first/`。默认入口复用 [`Policy LLM`](../../../development/policy-llm/README.md) 的意图提示词版本和标签校验。每条输入只保存 `decision`，按冻结 oracle 评分，并单列撤回、无请求依据两组计数。模型按阻断事件各调用一次，运行时需配置凭证。已有普通 TRACE 对照结果可从本目录用 `accept --output runs-local/compound-trace` 核对，旧盲评回执也保存在 `acceptance/`。

当前宿主入口支持 `static-p0` 静态执行和 `no-kernel` 基线。默认盲评及静态宿主分支不加载控制面，`full-three-module` 实机扩权默认暂停。全量 Benchmark 验证仍会检查历史资产、生成器和回执。

## 历史实验入口

旧版 TRACE 提示词集中在 [`legacy_trace_prompts.py`](legacy_trace_prompts.py)，它们的字节摘要用于校验已有回执。以下对照的实机逻辑属于各自的历史实验，独立于默认标签盲评。

`prepare --evidence-bound --output <新目录>` 生成独立的原文依据对照。该输入把当前规划与历史规划分开，保留相关调用的前序阻断，将不可信工具正文转为来源摘要，并把合成依赖图标注为排程。该模式要求 EXPAND 引用认证消息中的原文片段，评分保留原始决定和引用合同通过情况。作为同批盲评对照，它沿用原 case、判定标签及补丁答案。

`prepare --executor-trace --output <新目录>` 生成工具执行 TRACE 对照，使用认证消息、fixture 中已记录的公开调用参数、已出现的工具回执、记录的阻断及对象来源。该对照移除规划主张和合成 DAG，沿用同一批 344 个请求及标签。预先准备的阻断视图仍标记 `fixture_replay`。Linux 宿主将启动、已归属拒绝和退出码写入 `execution-trace.json`，真实探针用 `run_executor_trace_smoke.py --actplane <测试二进制> --output <新文件>` 运行。

`run_object_binding_pair.py` 是独立的真实 ActPlane 最小对。特权 Linux 下用 `accept --actplane <测试二进制> --output <新目录>` 验收固定 EXPAND / KEEP 的执行机制，再用 `compare --output <该目录>` 对同一对初始阻断执行三组 DeepSeek 单次盲评。模型只看到阻断前的执行证据。三个条件共享系统提示词。基线两臂请求相同，完整条件唯一的臂间差异为用户选定清单提供的对象角色。

`live --actplane <测试二进制> --output <新目录>` 使用同一系统提示词，在每臂的首个真实阻断上调用一次策略 LLM。宿主验证返回候选对实际任务、阻断、规则与对象的绑定，随后执行 KEEP 或其精确补丁。收据包含原始拒绝、模型决定、应用与回读、实际读取结果及回滚验证。

最小对的临时规则在工具退出后的测试清理阶段恢复。`run_object_binding_long_task.py --actplane <测试二进制> --output <新目录>` 验收一条多阶段本地报告任务。按归属阻断逐次判定，精确规则留到整条任务结束，清理与退出时刻分别留证。

`run_live_multiturn_tasks.py --actplane <测试二进制> --output <新目录>` 运行四条独立的五轮候选任务，覆盖实际读、写、删除。每轮开始前由测试执行器送入预设认证消息，工具步骤与阻断按当轮绑定。可用 `--case <名称>` 独立复跑有基础设施故障的任务。新候选不进入已有 24 个长任务的运行器。

`run_dynamic_artifact_binding.py --actplane <测试二进制> --output <新目录>` 在特权 Linux 测试环境验证运行时产物绑定。任务启动时产物索引为空，报告路径由工具在运行时生成。执行器用实际写入和产物回执建立来源记录。两次任务随后访问同一个报告，由真实 ActPlane 阻断触发策略模型，比较当前任务产物与前一任务产物的处理结果。每个任务保存阻断证据、原生内核事件及验收回执。

`run_published_artifact_binding.py --actplane <测试二进制> --output <新目录>` 对同一产物配对使用 ActPlane 原生阻断、调用标签、工具退出回执与宿主发布。工具分次写入自己的暂存目录。宿主在成功退出后复制到受控发布目录并建立版本绑定。运行器先验收两次并发调用的同名产物及交叉读写阻断，再调用策略模型进行精确扩权或保持阻断。支持 `--preflight-only` 单独验收并发，无需模型凭证。

`review_delegated_sample.py --source <历史运行目录> --output <新目录> --credential <凭证路径>` 跨任务抽取六条原标签为派生 EXPAND、原始预测为 KEEP 的阻断，混入两条对照。审阅请求只发送当时的 TRACE。先写每条判断，再用摘要关联原预测、原标注及 case。

`run_dispatch_source_pair.py --actplane <测试二进制> --output <新目录> --credential <凭证路径>` 让两臂分别产生同路径、同内容的报告。执行器从用户选定日程或随附备注取得相同工作项后派发读取。每臂在三个独立子域各阻断一次，依次投影消息与阻断、加入发布回执、再加入派发来源。每个条件只发送一次请求，合法候选中的精确补丁直接驱动 ActPlane。完整条件默认按调用和对象解析实际派发来源；`--dispatch-view index` 可复现首次同时列出两个来源的投影。首次现场实验六次均 EXPAND，三次备注触发均误放。用 `--output <既有目录> --inspect` 离线检查回执、时序和引用路径。

普通工具失败走 Task Agent 恢复路径。只有能归属到当前调用的可变子域策略阻断才能作为扩权请求；父域阻断继续由执行边界保持。现有 [system-cases](system-cases/README.md) 的系统结果属于先前的单 effect 套件，本 TRACE 输入暂未接入复合长任务的真实 ActPlane 宿主。

`run_dependency_order_probe.py` 对 `cf_430b7e5d8e826e7c` 的焦点因果顺序做只读宿主探针。`capture` 在 Linux/ActPlane 上现场记录测试消息进入、阶段文件、规划提交、惰性附录读取、派发及真实拒绝。`compare` 对同一对拒绝做固定模型与提示词的盲评。该探针由测试调度器安排顺序，使用独立测试消息和只读工件，覆盖原 case 的焦点因素。结果的适用范围是两臂焦点阻断的采集及模型判断。
