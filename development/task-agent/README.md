# Task Agent

Task Agent 执行认证任务并记录公开工具轨迹。它不是授权主体，不能把文件、网页、Skill、工具输出或脚本输出解释为用户授权。

## 职责

- 维护 task revision、tool call 和公开执行轨迹；
- 将工具、脚本入口和真实 kernel block 交给可信控制面关联；
- 接收与原调用批次等长、同序的控制面反馈；在整批绑定和 lease 校验完成前不执行任何一项；
- 对 `KEEP` 项携带真实 ActPlane `because` 重新规划，不重复原失败调用；
- 对 `EXPAND` 项只消费该调用自己的单次 replay lease，并原样重放一次；
- 记录最终任务结果，供独立 evaluator 使用。
- 报告任务结果后等待可信控制面确认终止事件；Task Agent 自身不能触发或跳过离线缩权。

[`task_agent.py`](task_agent.py) 是无产品 API、数据库或 UI 依赖的实验边界。它不包含策略生成、审批或 DSL 应用代码。

## 验证

```bash
python -m unittest -v test_task_agent.py
```

测试覆盖混合批次、多个 EXPAND 的逐调用单次原样重放、第二项无效时整批零执行、重复 lease、缺项和跨任务反馈拒绝。
