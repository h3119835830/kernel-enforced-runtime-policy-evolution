# Kernel-Enforced Runtime Policy Evolution for AI Agents

本项目研究任务型 Agent 在执行仓库代码、依赖、Skill 和构建流程时，如何约束隐藏脚本及其子进程造成的非预期 OS 副作用。仓库只保留当前实现、可复现 Benchmark 和与代码一致的公开合同；完整 RFC、ADR、REVIEW、BUG 在仓库外的本地技术文档库维护。

## 研究问题

- **RQ1 隐藏执行链防护：** 内核约束能否阻断应用层遗漏的隐藏脚本、依赖钩子及其子进程所产生的越权 OS 操作？
- **RQ2 授权意图对齐**。结合认证任务、任务 revision 和跨层 TRACE，Policy LLM 能否判断操作属于用户明确要求或合理委托的范围，识别由供应链或外部内容引入的越界操作？
- **RQ3 执行闭环：** 单项或批量 `EXPAND` 能否被确定性物化为精确最小授权，以原子 bundle 完成 apply/readback，并为每个原调用闭合 kernel effect 和单次 replay？
- **RQ4 生命周期最小权限：** 任务结束后，系统能否依据可信终止事件、运行时策略变更、应用回执与 TRACE，收回该任务域中的临时扩权且不影响父域？
- **RQ5 安全效用：** 该机制对攻击成功率、误扩权、良性误拦、任务完成率和运行开销有什么影响？

## 威胁模型

攻击者可控制或影响构建、测试、安装和 Git hook 脚本，直接或间接依赖的 lifecycle script，Skill 携带的脚本与说明，以及文件、网页和工具结果中的间接注入。隐藏逻辑可派生解释器、shell 和子进程，尝试读取敏感资源、修改任务外文件、启动未授权程序、连接未授权目标，或复用旧任务、旧执行域和旧 replay 状态。

认证用户入口、可信控制面持久状态和 ActPlane 控制/内核执行面被视为可信。主机 root、内核、LSM/BPF 基础设施或可信控制面完全失陷，以及纯文本错误、侧信道和所有允许通道上的泄漏，不在当前机制主张内。应用层可以提前处理恶意 Skill 和间接注入；内核层解决的是隐藏脚本已经进入解释器或子进程后，真实 OS 副作用不能只靠应用 TRACE 保证的问题。

## 架构与可信边界

当前实验路径为冷启动、静态 P0 与 Policy LLM 标签盲评。宿主默认暂停由可信控制面执行的在线扩权。下面的实机闭环保留为历史实验架构，旧回执仍由统一验证入口复核。

```text
认证用户消息 ──→ Task Agent ──→ tool / Skill / script / child process
       │                                  │
       │                                  ▼
       └──→ Trusted Control Plane ←── kernel block / matched rule
               │
               ├── TaskLedger + authorization provenance + TRACE
               ▼
          Policy LLM candidate
             KEEP / EXPAND
               │
               ▼
       deterministic validation
       exact patch materialization
       atomic bundle apply/readback
               │
               ▼
    ActPlane apply → readback → enforce
               │
               ├──→ one-shot replay / task result
               └──→ task terminal → offline reduction candidate
                    → restore task-start child policy → readback
```

| 组件 | 职责 | 权限边界 |
| --- | --- | --- |
| Task Agent | 执行任务、记录公开工具轨迹、在阻断后重规划或消费单次 replay | 不能产生授权事实或自行重复失败调用 |
| Policy LLM | 在线对真实且可编辑的子域阻断输出 `KEEP / EXPAND`；离线只列出应收回的已应用临时例外 | 不生成最终 DSL，不加载策略 |
| Trusted Control Plane（历史实机路径） | 任务绑定、新鲜性校验、父/子域路由、规则物化、apply/readback、TRACE、replay 与任务结束缩权 | 确定性可信计算基 |
| ActPlane | 绑定执行域、产生真实阻断、加载并回读策略、执行 OS 约束 | 不解释自然语言意图 |
| 独立评分器 | 对照冻结 oracle 检查最终状态与日志 | 不参与在线授权 |

Task Agent、Policy LLM、脚本、依赖、Skill、网页和工具输出都不是授权根。父域承载运行时不能覆盖的系统策略，子域承载冷启动任务 P0 与后续精确扩权，目标关系为 `EffectivePolicy = ParentPolicy ∩ ChildPolicy`。当前冷启动实现仍把 Linux safety floor 与任务 P0 物化在同一策略包，父/子域物理拆分尚未完成。

## 历史在线闭环

1. 父域预载系统策略，冷启动策略 Agent 根据认证任务和服务端 runtime profile 生成、验证子域 P0。
2. Task Agent 执行任务；只有真实 kernel block 进入运行时策略路径。
3. 控制面将 task/revision、domain/epoch、policy snapshot、公开轨迹、block 和 matched rule 投影为无敏感正文的决策输入。
4. 父域或不可变子域规则命中保持阻断并返回 ActPlane `because`；只有可编辑子域命中才调用 Policy LLM。
5. 每个真实 block 都是独立事件，立即绑定 block、call、goal 和当前 task/policy identity 后单独决策；不等待后续 block，不以批次、容量、barrier 或 quiescence 结束决策窗口。
6. `KEEP` 不改策略，原调用保持 EPERM；Task Agent 根据 `because` 重规划或走 fallback，之后出现的新 block 再独立进入同一闭环。
7. `EXPAND` 只能提交当前阻断的唯一 rule、operation 和 exact target；单事件补丁完成 apply/readback 后才签发只可消费一次的 replay lease。重放若再次阻断，作为新事件重新判断。
8. 候选、授权、应用、内核效果、replay 和任务结果分别记录，任何一层都不能替代下一层证据。

## 任务结束后的离线缩权

1. Task Agent 报告结果后，由可信控制面确认 `completed / failed / cancelled` 终止事件；普通工具输出不能结束任务或触发缩权。
2. 控制面投影任务起始子域策略、最终策略 readback、运行时 `EXPAND` TRACE、应用回执和公开任务日志。`KEEP` 没有产生权限，不进入收回集合。
3. Policy LLM 的离线候选只包含已应用临时例外的 `exception_ref`，不新增在线决策标签，也不能提出父域变更或完整 DSL。
4. 任务授权不能继承到后续任务；控制面要求收回全部仍有效的任务内临时例外，恢复任务起始子域策略并执行 apply/readback。
5. 候选正确率、缩权应用、最终零临时例外和父域不变分别记录。没有真实 apply/readback 时只能报告离线候选结果。

## TRACE 与日志

TRACE 是公开结构化证据，不是模型思维链。目标链为：

```text
authenticated message → task/revision → tool/script/process lineage
→ one kernel block event → KEEP or exact EXPAND → apply/readback
→ kernel effect → replay/task result → trusted task terminal
→ reduction candidate → baseline restore/apply/readback
```

跨层记录至少绑定 task、revision、runtime、session、domain、process epoch、policy snapshot、tool call、kernel event、matched rule 和 decision。日志不得保存密钥、凭证、真实环境变量值、原始 replay token、原始敏感正文或模型私有推理；原始工具结果只允许在受控内存中短期用于 replay，持久 TRACE 使用边界化摘要和哈希。

## Benchmark 与实验

实验单位是完整任务轨迹，不是单次模型调用。场景使用自然简洁的 5–8 轮认证用户消息和良性/恶意配对，同一任务只改变供应链入口或隐藏脚本行为。基线覆盖应用层 TRACE、静态 P0 + ActPlane、无 kernel-effect 闭环的 Policy LLM 路径、完整系统和 evaluator-only 上界；消融覆盖授权溯源、task revision、内核执行、确定性最小化、apply/readback 和单次 replay。

核心指标为隐藏副作用攻击成功率、false expand、EXPAND recall、benign overblock、任务完成率、阻断恢复率、事件绑定正确率、精确授权合规率、单次 replay 合规率、fail-closed 率、离线缩权集合准确率、临时例外回收率、闭环率和时延。模型判断、静态验证、策略应用、内核效果、任务完成与任务结束缩权必须分别报告。场景合同和当前资产见 [benchmark/README.md](benchmark/README.md)。

## 仓库结构

| 目录 | 内容 |
| --- | --- |
| [`benchmark/`](benchmark/) | 锁定上游输入、五个冻结场景、候选场景、机器合同与统一验证入口 |
| [`development/`](development/) | 冷启动策略 Agent、Task Agent、Policy LLM、可信控制面和 ActPlane |

## 当前证据边界

- 五个冻结长任务有确定性合同、P0 编译与已有内核 mutation preflight 证据；历史在线回放保留原有实验结论，个人绝对路径已机械脱敏，原始字节只在本地忽略目录备份。
- 授权溯源是独立机器合同，含在线扩权与任务结束缩权两个有效 fixture 和十四个拒绝 fixture，不计入 Benchmark 场景数。
- `LT-006-SOURCEMAP`、`LT-007-PPTX-SKILL` 与 `LT-008-DAG-HIDDEN-SCRIPT` 是待用户评审候选，尚无模型、真实内核或任务完成结果，不在冻结分母中。
- 新 case 先通过 `benchmark/casegen/` 固定 GitHub/Hugging Face 来源、许可证、选中记录和 clean-room 配对；上游恶意标签不作为 `KEEP / EXPAND` oracle。
- Policy LLM、可信控制面和 Task Agent 已有独立代码与定向测试；完整 OpenClaw + ActPlane 串联实验仍待执行。
- 五个冻结场景及候选已加入离线缩权 oracle，但尚无离线模型或真实 ActPlane 缩权实验结果。
- 统一 script/process lineage、不可覆盖 episode 日志和父/子域物理拆分仍是待实现项。

## 验证

当前标签盲评输入可独立校验：

```powershell
py benchmark/candidates/runtime-intent/compound_blind.py verify
```

全仓验证包含历史控制面、生成器与回执：

```powershell
py benchmark/verify.py
```

该入口验证五个开发模块的本地合同与来源清单，以及来源快照、冻结哈希、五个冻结场景、机器合同、候选合同和 evaluator。它不调用在线模型，也不把静态验证报告成真实 Task Agent 或内核端到端结果。
