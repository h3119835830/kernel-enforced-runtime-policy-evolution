# Policy LLM

职责包括：

- 从可信控制面事件构建任务账本和授权溯源图；
- 基于认证消息、task/revision、domain/epoch 和策略版本进行意图对齐；
- 只输出 `KEEP` 或 `EXPAND`；
- 为 `EXPAND` 生成精确、最小且受 P0 上限约束的 DSL 改写；
- 输出结构化 TRACE 引用，连接输入证据、决策、DSL、应用回执和实际效果。

TRACE 是可审计的结构化溯源，不记录或暴露模型私有推理。Policy LLM 不能创建/切换任务、直接绕过控制面加载策略，也不能把不可信文本当作授权来源。

`src/` 已放入 19 个真实核心文件，主要入口是 `runtime_policy_agent.py`、`runtime_decision_context.py`、`policy_feedback.py`、`controller.py` 和 `pi_rpc.py`，并附带三个评估/探针脚本及定向测试。完整 AgentScope 壳与前端未复制。

`provenance/patches/` 保存 7 个来源补丁。该覆盖层已在 WSL 原生 AgentScope 宿主中通过 36 项定向测试。TaskLedger/溯源图 v2 仍是候选合同和影子模式，不能写成已完整实现。
