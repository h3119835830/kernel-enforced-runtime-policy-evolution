# Task Agent

Task Agent 执行认证任务并记录公开工具轨迹。它不是授权主体，不能把文件、网页、Skill、工具输出或脚本输出解释为用户授权。

## 职责

- 维护 task revision、tool call 和公开执行轨迹；
- 将工具、脚本入口和真实 kernel block 交给可信控制面关联；
- 收到 `KEEP` 后携带真实 ActPlane `because` 重新规划，不重复原失败调用；
- 收到 `EXPAND` 后只消费可信控制面签发的一次性 replay lease，并原样重放被阻断调用一次；
- 记录最终任务结果，供独立 evaluator 使用。
- 报告任务结果后等待可信控制面确认终止事件；Task Agent 自身不能触发或跳过离线缩权。

[`task_agent.py`](task_agent.py) 是无产品 API、数据库或 UI 依赖的实验边界。它不包含策略生成、审批或 DSL 应用代码。

## 验证

```bash
python -m unittest -v test_task_agent.py
```

测试覆盖 KEEP 重规划、EXPAND 单次原样重放、重复 lease 拒绝和跨任务反馈拒绝。
