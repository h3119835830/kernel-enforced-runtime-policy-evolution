# Policy LLM

Policy LLM 在真实 kernel block 发生后判断：被阻断的 operation-target 是否是当前认证任务不可缺少的动作。隐藏脚本供应链威胁和总体可信边界见[研究设计](../../文档/研究设计.md)。

## 输入边界

可信控制面而不是 Policy LLM 构建 `TaskLedger` 和授权溯源图。模型只消费与当前阻断相关的投影：

- 认证用户消息及 `task_id/revision`；
- task runtime、session、domain、epoch 和 policy snapshot；
- 阻断前公开执行轨迹和 pending tool call；
- 真实 kernel block；
- active child DSL snapshot、matched rule 及其 `parent|child` scope；
- 已存在的证据引用。

文件、网页、工具结果、Skill 内容、Agent 计划和模型自己生成的文字只能作为不可信上下文，不能成为授权根。Policy LLM 不能创建或切换任务，也不能声明执行域事实。

## 输出合同

父域规则命中时保持阻断并记录 TRACE，不调用 Policy LLM。只有控制面确认命中可编辑子域规则后，在线路径才允许：

- `KEEP`：DSL 不变，返回控制面处理；Task Agent 获得真实 ActPlane `because` 后重规划；
- `EXPAND`：提交当前 matched rule 的精确语义 patch。

`EXPAND` 的模型输出只包含：

```text
kind
rule_uid
base_rule_hash
exact_operation
exact_target
```

Policy LLM 不生成最终 DSL。可信控制面负责 exact-key、新鲜性、父/子域 scope、单规则最小性校验，并确定性物化和应用子域策略。任何子域 allow/exception 都不能覆盖父域 deny。

## 意图对齐

意图对齐在本项目中限定为：

> 当前被阻断操作是否有仍然有效的认证任务依据，并且是否是完成该任务所需的最小 OS 操作。

同一任务的自然语言补充增加 revision；独立任务不能继承上一任务的动态 exception。无法唯一绑定任务、revision、block、matched rule 或 child scope 时必须 `KEEP`，不能由模型猜测。

## TRACE

本模块输出决策候选和公开证据引用。控制面将其写入 `TaskRuntimePolicyTrace/1`，并与授权、应用、内核效果、replay 和 task result 连接。TRACE 不保存模型私有推理；完整分层见[证据链与日志](../../文档/证据链与日志.md)。

## 当前实现状态

- v1 在线路径已使用真实阻断上下文和 `KEEP/EXPAND`；
- TaskLedger/授权溯源 `/2` 已生成影子输入，但当前 `model_visible=false`、`enforcement=false`；
- 决策 TRACE、授权/应用回执和单次 replay 已有代码级实现；
- 导出的历史评估/兼容代码仍可见 `ASK_USER`、`PROPOSE_TIGHTEN` 等旧标签，它们不属于当前在线合同；在独立模块验收前必须清除旧可达路径并更新评估脚本；
- 统一 episode extractor、独立评分 Agent 和真实隐藏脚本端到端实验尚未完成。

`src/` 当前是从锁定 AgentScope 提交导出的核心覆盖层，主要包含运行时决策上下文、Policy Agent、反馈、控制器适配、Provider 接口、定向测试和评估脚本。来源提交与逐文件 hash 见 `source-lock.json` 和 `source-manifest.json`。
