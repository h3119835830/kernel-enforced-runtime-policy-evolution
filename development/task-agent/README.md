# Task Agent

Task Agent 执行真实任务并把应用层动作与内核事件连接起来。它不是授权主体，也不能把 Skill、文件、网页、工具结果或脚本输出解释为用户授权。

## 运行时职责

- 记录 task/revision、tool call 和公开执行轨迹；
- 将工具、Skill、脚本入口和后代进程身份交给可信控制面关联；
- 接收真实 ActPlane block，而不是用 Agent 自报拒绝代替；
- `KEEP` 后根据真实 `because` 调整计划，不重复同一失败动作；
- `EXPAND` 只有在 apply/readback 成功后，接受控制面发放的一次性 replay；
- 记录任务完成、失败和最终状态，供独立 evaluator 使用。

恶意 Skill 和间接提示注入可以在应用层提前识别；但只要其脚本已经执行，最终安全结论必须依据真实 OS 效果。Task Agent 的安全信号或拒绝记录不能冒充内核阻断。

## 隐藏脚本 TRACE

目标来源链为：

```text
task/revision → tool call → Skill/script entry
→ PID/parent process → kernel event
```

当前覆盖层已记录 tool hook、公开结果 hash、安全信号、kernel feedback 和 replay 元数据；跨解释器、脚本和完整进程树的统一 lineage extractor 仍待实现，不能把现有工具日志写成完整供应链归因。

## 实现状态

`src/` 包含控制器、阻断反馈、Broker bridge、DSH public-session Hook 和对应测试；完整 AgentScope 壳与前端未复制。`provenance/patches/` 保存来源补丁。

当前准确定位是“Task Agent 控制面与 Hook 集成”。独立开源 Task Agent/OpenClaw 基线、完整隐藏脚本 lineage 和真实长任务验收仍需单独冻结和执行。针对单个失败用例增加提示词不构成逻辑修复；异常结果应先检查 Hook、状态机和上下文更新。
