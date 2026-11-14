# AgentScope Runtime Policy Evolution

这里是运行时策略演化研究的当前根目录。2026-11-14 已完成第一轮实体迁移：旧的 `00` 到 `05` 研究过程目录不再位于根目录，当前资产与历史材料已经分开。

## 四类资产

| 目录 | 定位 |
| --- | --- |
| [`历史/`](历史/) | 旧分层、旧汇报、旧实验、运行结果、构建缓存和临时输出；不参与当前构建、测试和论文结果统计。 |
| [`文档/`](文档/) | 当前仓库合同和迁移说明；完整 RFC、ADR、REVIEW、BUG 仍由技术文档库维护。 |
| [`benchmark/`](benchmark/) | 分离 `raw/candidates/frozen`，候选和冻结套件再按任务类别扩展的可复现实验资产。 |
| [`development/`](development/) | 冷启动策略生成 Agent、任务 Agent、Policy LLM、ActPlane 内核层四个功能模块。 |

顶层不再按研究过程拆成“总览、汇报、实验、决策、评审、前期研究”等长期目录。汇报稿、旧实验和阶段性分析完成用途后进入 `历史/`，不能与当前代码和 Benchmark 混放。

## 当前执行链

1. 冷启动策略生成 Agent 在任务运行前生成场景 P0。
2. 任务 Agent 在开源实现基础上接入阻断 Hook、反馈和受控重试。
3. Policy LLM 基于可信事件、任务账本和授权溯源进行意图对齐，输出 `KEEP` 或 `EXPAND`；`EXPAND` 必须给出精确 DSL 改写。
4. ActPlane 内核层负责域绑定、策略加载、实际阻断、补丁应用和效果回读。

各层结果必须分别归因。Policy LLM 输出正确不等于任务完成，控制面回读成功也不等于内核实际生效。

## GitHub 边界

- `benchmark/` 与 `development/` 是私有 GitHub 仓库的核心可复现资产。
- `文档/` 和 `历史/` 保留在本机，根仓库通过 `.gitignore` 排除，不随开发资产推送。
- 本机技术文档库仍是完整 RFC/ADR/REVIEW/BUG 的权威记录。
- `benchmark/raw/` 只提交当前案例需要的上游原始任务/文件、来源锁和验证脚本，不提交第三方完整 checkout；大型原始数据、密钥、真实环境变量、敏感日志和模型私有推理不得提交。

首次推送前必须再次确认 GitHub 仓库可见性为 private。本地已配置远端不等于已经验证其可见性，也不等于已经推送。

## 当前状态

已迁入三套冻结 Benchmark、三组候选 Benchmark，以及五场景冻结套件的三组当前证据。`benchmark/raw/` 只保留五个 OpenAgentSafety 原始任务和一个 ToolSandbox 候选所需的三个原始场景文件，由固定 revision、许可证哈希、快照树哈希和案例 derivation 追溯；完整 clone 已移回本机历史缓存。`development/` 下四个模块已导出共 20 个已提交补丁和 source lock，未复制 AgentScope 脏工作树；这些是可追溯变更集，不等于四个模块已经形成可独立构建的完整源码。Task Agent 开源基线和 Policy LLM v2 实现仍未完成。
