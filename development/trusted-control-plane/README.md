# Trusted Control Plane

可信控制面是独立的确定性 TCB，不属于 Policy LLM，也不属于 ActPlane 内核。它连接认证任务、公开 TRACE、真实 kernel block、策略候选、应用回读、一次性 replay 和任务结束后的子域缩权。

## 在线路径

1. kernel rule 命中后，原调用先得到真实 EPERM；可信宿主按 task/runtime/domain/process/snapshot 绑定记录 block。事件流不限制任务总 block 数，只把每次 Policy LLM/控制面调用切成 1–8 项的有序批次；容量、认证 revision、策略 snapshot、显式任务 barrier 或 quiescence 均可结束当前批次；
2. 批次含父域或不可变规则时，由控制面逐项确定性 `KEEP`，返回真实 `because`，不调用模型；
3. 全部为可编辑子域规则时，可信控制面把任务开始、认证消息摘要、阻断前派生意图、外部观察顺序和运行时绑定追加到 hash-chain task ledger，再构建与机器合同同构的授权溯源投影；
4. 候选必须完整、同序、无重复地覆盖整批 block、call 与 goal，任一项无效则整批失败关闭；
5. `KEEP` 项不改策略；`EXPAND` 项必须精确绑定唯一 rule、operation 和 target，并把 `explicit_user` 或 `delegated_goal` 依据闭合到当前任务证据；
6. 同批多个补丁必须作为一个 ActPlane 原子 bundle 完成 apply/readback，禁止部分生效；
7. 执行门先 prepare 整批状态转换，策略闭合后再原子 commit，不能逐项提交造成部分恢复；commit 失败时控制面原子回滚刚应用的策略 bundle 并 readback；
8. `KEEP` 返回阻断原因，每个 `EXPAND` 原调用分别取得只可消费一次的 replay lease。

[`provenance.py`](provenance.py) 负责权威投影和可选 JSONL 持久账本，[`control_plane.py`](control_plane.py) 负责确定性校验、应用门控、TRACE 和 replay lease。账本只保存认证消息正文的 SHA-256、task/runtime 绑定、结构化派生意图和前序事件 hash，不保存认证消息原文、凭证、真实环境变量值或模型私有推理。派生意图固定标记为 `planner_candidate_not_authority`，其 `derived_from_refs` 和 `influenced_by_refs` 必须显式区分目标派生与外部内容影响。hash chain 能发现离线改写，但不能替代宿主文件权限、可信写入者身份或签名/WORM 存储。

每条 `TaskRuntimePolicyBatchTrace` 的身份同时绑定 task binding、ledger head、完整候选、逐项决策、应用回执和执行门回执；application receipt 引用也绑定 task，不能只由 ActPlane 返回体决定。策略状态证据分开记录 snapshot policy hash 与 runtime patch digest。当前合同明确标记 `snapshot_hash_covers_runtime_patches=false`，因此不能把未变化的 snapshot hash 当作运行时补丁已经进入同一摘要的证明。

隐藏后代操作通过 `runtime_effect` 关联到真实公开工具调用；进程链、PID 命名空间映射、
domain 和 snapshot 的核验由可信采集适配器完成。投影函数只接受该适配器形成的可信记录，
字段中的 `authority` 字符串本身不是签名，也不能验证任意外部 JSON 的真实性。
外部观察与派生意图具有单调 `runtime_sequence`：预先派生的意图可以支撑受限实现步骤；
先观察后新增的动作会保留 `influenced` 边供模型判断，不能通过改写 TRACE 消除来源。
旧 `system-cases` 单用例适配器使用 root ptrace 观察进程链，并在 ActPlane 拒绝后将对应线程
短暂保持在 syscall-exit stop；这不是 ActPlane 内核自身提供的通用挂起实现。复合长任务宿主
改为“EPERM 后捕获 → 多批次策略 → 一次性 replay”，不要求把任意多个线程同时挂起。
`runtime_event_loop.py` 负责 revision/snapshot fence、重复与 stale 拒绝、后续批次和 replay
记账；`CapturedBatchExecutionGate` 负责整批路由；`AtomicSnapshotRuleAdapter` 通过完整 snapshot
stage/commit/readback 关闭多规则部分生效窗口。当前这些宿主原语已实现并有确定性单测，真实
复合 supervisor、并发后代和 privileged ActPlane campaign 尚未验收。

## 离线缩权路径

本轮账本与 TRACE 加固没有改变以下缩权语义；真实离线缩权仍需单独讨论和验收。

1. 只接受可信控制面绑定当前 task/domain/process epoch 的终止事件；
2. 从运行时批次 TRACE 中逐项提取完成原子 apply/readback 的子域临时例外，`KEEP` 和未应用候选不进入集合；
3. Policy LLM 只返回 `remove_exception_refs` 候选，不能生成规则正文；
4. 控制面要求任务结束时收回全部仍有效的任务内例外，恢复任务起始子域策略；
5. apply/readback 必须证明临时例外集合为空且父域没有变化，否则缩权不闭合。

## 验证

```bash
python -m unittest -v test_control_plane.py
```
