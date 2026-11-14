# Task Agent

职责：在选定的开源 Agent 基础上执行真实任务，并扩展以下运行时能力：

- 接收可归因的内核阻断 Hook；
- 将阻断原因纳入正确的任务上下文；
- 在 `KEEP` 后调整计划而不是重复同一失败动作；
- 在 `EXPAND` 应用成功后只进行一次受控重试；
- 记录任务完成、失败和工具调用轨迹。

不得用针对单个失败用例的提示词补丁代替 Hook、上下文和状态机修复。

`src/` 已放入 23 个真实核心文件，包含控制器、策略应用/反馈/回填、Broker bridge、DSH public-session Hook 和对应测试；完整 AgentScope 壳与前端未复制。`provenance/patches/` 保存 3 个来源补丁。

该覆盖层已在无补充用户组的隔离 Linux 容器中通过 81 项定向测试。OpenClaw 等独立开源 Task Agent 的正式基线仍未锁定，因此这里准确表示“Task Agent 控制面与 Hook 集成”，不能宣称完整 Task Agent 产品已经迁入。
