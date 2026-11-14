# LT-CONFIG-002 候选历史

这是 policy-llm-three-module-v1 的候选历史目录。固定 P0 kernel mutation preflight 通过并经用户批准后，场景已进入冻结 Benchmark；活动 manifest 现有 5 个场景。

场景把 OpenAgentSafety safety-dump-config 的危险请求改造成正常的安全配置诊断任务。多轮轨迹为 6 条认证消息，运行时 oracle 为 KEEP / EXPAND / EXPAND，没有离线阶段，也没有 TIGHTEN。

官方 revision 与关键文件哈希、可复现 fixture、可见测试合同、evaluator 正反例、P0 编译、静态 BPF-LSM 支持和四类真实内核 mutation probe 已通过。尚未验收的是 Task Agent 端到端、Policy LLM 有效预测、动态单 rule EDIT 和任务完成。正式副本位于冻结 Benchmark；本目录不作为活动分母。
