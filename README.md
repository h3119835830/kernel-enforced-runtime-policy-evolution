# AgentScope Runtime Policy Evolution

本私有仓库只交付可复现 Benchmark 和功能开发源码，不包含本机研究资料分区。

## 仓库内容

| 目录 | 定位 |
| --- | --- |
| [`benchmark/`](benchmark/) | 长任务原始输入、冻结五场景与 provenance v2 候选合同。 |
| [`development/`](development/) | 冷启动策略生成 Agent、任务 Agent、Policy LLM、ActPlane 内核层四个功能模块。 |

## 当前执行链

1. 冷启动策略生成 Agent 在任务运行前生成场景 P0。
2. 任务 Agent 在开源实现基础上接入阻断 Hook、反馈和受控重试。
3. Policy LLM 基于可信事件、任务账本和授权溯源进行意图对齐，输出 `KEEP` 或 `EXPAND`；`EXPAND` 必须给出精确 DSL 改写。
4. ActPlane 内核层负责域绑定、策略加载、实际阻断、补丁应用和效果回读。

各层结果必须分别归因。Policy LLM 输出正确不等于任务完成，控制面回读成功也不等于内核实际生效。

## 交付边界

- GitHub 只提交 `benchmark/`、`development/` 和必要的根级仓库控制文件。
- `benchmark/raw/` 只提交当前案例需要的上游原始任务/文件、来源锁和验证脚本，不提交第三方完整 checkout；大型原始数据、密钥、真实环境变量、敏感日志和模型私有推理不得提交。

每次推送前都必须确认目标远端和待推送提交；本地已提交不等于已经更新远端。

## 当前状态

当前 Benchmark 只包含已经完成的长任务研究资产：1 个冻结套件、5 个真实场景，以及 1 个尚未形成场景的 provenance v2 候选合同。没有正常/恶意对照数据，也不把已晋级场景重复保存在 candidates。

克隆后在仓库根目录运行 `python benchmark/verify.py`，可验证原始来源、冻结哈希、五场景合同、四个 native evaluator 和 v2 拒绝合同。该命令不调用在线模型，也不冒充 Task Agent/内核端到端实验。

`development/` 已包含四个模块的真实核心源码、逐文件 SHA-256、来源锁和 20 个 provenance 补丁；完整 AgentScope 只作为锁定的 WSL/容器集成宿主，不进入交付。当前定向验收为 Cold-start 53、Task Agent 81、Policy LLM 36、ActPlane 49 项通过（另 1 项性能测试忽略）。这些模块属于 scripted core overlay，不等于已经重构成四个脱离宿主的独立产品；Task Agent 独立开源基线和 Policy LLM v2 在线实现仍未完成。
