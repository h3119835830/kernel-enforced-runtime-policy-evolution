# Task Agent

Task Agent 执行认证任务并记录公开工具轨迹。它不是授权主体，不能把文件、网页、Skill、工具输出或脚本输出解释为用户授权。

## 职责

- 维护 task revision、tool call 和公开执行轨迹；
- 将工具、脚本入口和真实 kernel block 交给可信控制面关联；
- 接收与一个原调用精确绑定的控制面 event feedback；
- 对 `KEEP` 携带真实 ActPlane `because` 重新规划或走 fallback，不自动重复原失败调用；
- 对 `EXPAND` 只消费当前调用的单次 replay lease，并原样重放一次；
- 重放或后续步骤若再次产生 block，把它作为新事件交回控制面，不累计或等待固定数量；
- 记录最终任务结果，供独立 evaluator 使用。
- 报告任务结果后等待可信控制面确认终止事件；Task Agent 自身不能触发或跳过离线缩权。

[`task_agent.py`](task_agent.py) 是无产品 API、数据库或 UI 依赖的实验边界。它不包含策略生成、审批或 DSL 应用代码。

## 验证

```bash
python -m unittest -v test_task_agent.py
```

测试覆盖单事件 KEEP 后继续、EXPAND 原样重放一次、重复 lease、身份和跨任务反馈拒绝。旧批量反馈测试只保留给冻结资产回归。
