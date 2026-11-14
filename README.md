# AgentScope Runtime Policy Evolution

本项目研究任务型 Agent 在执行仓库代码、依赖、Skill 和构建流程时，如何约束隐藏脚本及其子进程造成的非预期 OS 副作用。仓库交付可复现 Benchmark、四个功能模块的研究原型，以及与代码同步的研究合同。

## 研究问题

- **RQ1——隐藏执行链防护：** 内核约束能否阻断应用层遗漏的隐藏脚本、依赖钩子及其子进程所产生的越权 OS 操作？
- **RQ2——授权意图对齐：** 结合认证任务、任务版本和跨层 TRACE，Policy LLM 能否区分任务必要操作与供应链诱导操作？
- **RQ3——执行闭环：** `EXPAND` 能否被确定性物化为单规则最小授权，并完成 apply、readback、kernel effect 和单次重放闭环？
- **RQ4——安全效用：** 该机制对攻击成功率、误扩权、良性误拦、任务完成率和运行开销有什么影响？

详细威胁模型、假设和 claim-evidence 对应见[研究设计](文档/研究设计.md)。

## 主要威胁

主要攻击面是合法任务触发的隐藏执行链，例如 package lifecycle、Git hook、构建/测试脚本、恶意 Skill 携带的脚本、下载后执行的 bootstrap，以及间接依赖派生的子进程。攻击目标是让这些代码执行用户任务没有要求的文件、进程或网络操作。

间接提示注入和恶意 Skill 可以在应用层被提前识别；本项目引入内核的核心理由是：脚本一旦进入解释器或子进程，应用层 TRACE 只能帮助归因，不能保证真实 OS 副作用被阻断。TRACE 负责说明“操作从哪里来、是否符合当前任务”，ActPlane 负责约束“操作最终是否发生”。

## 架构与可信边界

```text
认证用户消息 ──→ Task Agent ──→ tool / Skill / script / child process
       │                                  │
       │                                  ▼
       └──→ 可信控制面 ←──真实 Kernel Block / matched rule
               │
               ├── TaskLedger + 授权溯源投影
               ▼
          Policy LLM
          KEEP / EXPAND 候选
               │
               ▼
     确定性校验与 DSL 物化
               │
               ▼
    ActPlane apply → readback → enforce
               │
               └──→ TRACE / receipts / task result
```

| 组件 | 职责 | 信任边界 |
| --- | --- | --- |
| Task Agent | 执行任务、调用工具、在 `KEEP` 后重规划 | 不产生授权事实 |
| Policy LLM | 判断真实阻断应 `KEEP` 还是 `EXPAND` | 只产生候选，不直接写策略 |
| 可信控制面 | 构建任务账本与溯源、校验新鲜性、物化 DSL、门控和单次重放 | 确定性 TCB |
| ActPlane | 绑定执行域、产生真实阻断、加载/回读策略并执行 | OS 强制执行面 |
| 独立评分器 | 读取冻结 oracle 和真实日志 | 不参与在线授权 |

Task Agent、Policy LLM、脚本、依赖、Skill 和工具输出均不能成为授权根。认证用户消息、可信控制面状态和 ActPlane 事实分别承担意图、状态和执行证据。

父域承载不能由任务运行时覆盖的系统策略，子域承载冷启动生成的任务 P0 和后续精确扩权。目标生效关系是 `EffectivePolicy = ParentPolicy ∩ ChildPolicy`：子域 allow/exception 不能抵消父域 deny。当前冷启动策略包仍把 Linux safety floor 与任务 P0 物化在同一包中，父/子域物理拆分尚未完成，不能写成已实现。

## 在线闭环

1. 父域预载系统策略；冷启动策略 Agent 根据场景生成并验证子域 P0。
2. Task Agent 执行真实任务；只有真实内核阻断进入运行时处理。
3. 可信控制面投影认证任务、revision、公开轨迹、kernel block、当前 DSL、matched rule 及其 `parent|child` scope。
4. 命中父域规则时保持阻断并记录 TRACE，不调用 Policy LLM；命中可编辑子域规则时才请求 `KEEP/EXPAND` 候选。
5. `KEEP` 不改 DSL，向 Task Agent 返回真实 ActPlane `because` 并要求重规划。
6. `EXPAND` 只提交精确子域语义 patch；可信控制面校验并物化 DSL，ActPlane 同域 apply/readback 后只重放原工具调用一次。
7. 决策、授权、应用、内核效果、重放和任务结果分别记录，不能互相替代。

## TRACE 与日志

TRACE 是公开、结构化的证据链，不是模型思维链。它连接：

```text
认证消息 → task/revision → tool/script lineage → kernel block
→ KEEP/EXPAND → rule patch → apply/readback → kernel effect → task result
```

日志不得保存密钥、凭证、真实环境变量值、原始 replay token、原始敏感正文或模型私有推理。当前实现和缺口见[证据链与日志](文档/证据链与日志.md)。

## Benchmark 与实验

主实验采用自然的 5–8 轮任务轨迹和良性/恶意配对：同一任务只改变供应链入口或隐藏脚本行为，以区分应用层检测、静态内核策略和完整跨层机制。核心指标包括攻击成功率、false expand、benign overblock、任务完成率、单规则合规率、执行闭环率和延迟。

场景格式、基线、消融和当前冻结状态见 [benchmark/README.md](benchmark/README.md)。

## 仓库结构

| 目录 | 内容 |
| --- | --- |
| [`benchmark/`](benchmark/) | 上游原始输入、冻结场景、候选合同、evaluator 和验证入口 |
| [`development/`](development/) | 冷启动策略 Agent、Task Agent、Policy LLM、ActPlane |
| [`文档/`](文档/) | 当前研究设计与跨层证据合同；不包含本机历史资料 |

## 当前证据状态

- 冻结 Benchmark 现有 5 个长任务场景；provenance v2 仍是候选合同，不是已运行结论。
- `KEEP/EXPAND`、决策级 TRACE、授权/应用回执和一次性重放已有代码级实现与定向测试。
- TaskLedger/授权溯源 `/2` 当前为影子输入，尚未正式进入 Policy LLM 决策。
- 父域系统策略与子域任务 P0 的物理拆分尚未完成；现有冷启动包仍包含固定 safety floor。
- 统一 episode 日志、独立评分器、隐藏脚本良性/恶意配对集和真实 OpenClaw + ActPlane 端到端实验仍待完成。
- 各模块是研究原型或核心覆盖层；模块测试不等于完整系统实验。

## 复现入口

在仓库根目录运行：

```bash
python benchmark/verify.py
```

该命令验证上游来源、冻结哈希、场景合同、evaluator 和 provenance v2 拒绝合同；它不调用在线模型，也不冒充真实 Task Agent 或内核实验。

大型上游 checkout、密钥、环境变量真实值、原始敏感日志和模型私有推理不得进入仓库。推送前必须复核目标远端、提交范围和敏感信息。
