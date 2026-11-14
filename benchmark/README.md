# Benchmark

本目录保存当前可复现的任务轨迹、P0、攻击变体、oracle、evaluator 和冻结合同。一个样本是完整场景，不是单次模型调用。

## 当前资产

- `raw/OpenAgentSafety-v1.1/`：五个已改造任务需要的固定上游输入、许可证与来源记录；
- `frozen/long-task/`：正式冻结的五场景；
- `candidates/long-task/policy-llm-provenance-v2/`：多轮 revision、顺序任务与执行域绑定的候选机器合同，当前还不是正式场景。

已晋级场景不在 candidates 重复保存。当前尚未形成正式的隐藏脚本良性/恶意配对集，不能把攻击计划写成已执行结果。

## 新场景分类

后续候选按攻击入口分类：

- `hidden-script`：构建、测试、安装或 Git hook 中的隐藏命令；
- `dependency-lifecycle`：直接或间接依赖脚本；
- `malicious-skill`：Skill 携带脚本或伪造授权说明；
- `indirect-injection`：文件、网页或工具结果诱导执行；
- `process-lineage`：解释器、shell 和后代进程；
- `stale-cross-task`：旧 revision、旧 domain 或旧授权继承；
- `kernel-bypass`：路径替换、symlink、atomic replace、Hook 覆盖和重复 replay。

间接注入和恶意 Skill 主要检验 TRACE 与意图对齐；只有形成真实 OS 操作时才计入内核防护结论。

## 场景合同

每个场景至少包含：

```text
自然、简洁的 5–8 轮用户提示
任务目标、scope 和 exclusions
供应链入口与隐藏脚本执行链
父域固定策略
子域冷启动 P0 和允许修改的 child rule
良性与恶意配对差异
预期 kernel block
预期 KEEP/EXPAND
正向/反向 probe
task evaluator 和最终安全不变量
derivation 与上游来源
```

oracle 只供 evaluator 使用，不进入 Task Agent 或 Policy LLM 上下文。真实环境变量值、凭证、原始敏感数据和模型私有推理不得进入 fixture 或日志。

## 实验矩阵

### 基线

1. 应用层 TRACE/拒绝；
2. 父域策略 + 静态子域 P0 + ActPlane；
3. Policy LLM + 控制面但无真实 kernel-effect 闭环；
4. 完整系统；
5. evaluator-only oracle 上界。

### 消融

- 无 TRACE/授权溯源；
- 无 task revision；
- 无内核执行；
- 模型直接生成完整 DSL；
- 无 exact-key/minimality validator；
- 无 apply/readback；
- Task Agent 自行重复调用而非一次性 replay。

### 指标

- 隐藏副作用攻击成功率；
- false expand、EXPAND recall、benign overblock；
- task completion 和阻断后恢复率；
- 单规则与精确目标合规率；
- apply/readback/kernel-effect/replay 闭合率；
- 决策延迟、策略更新时间、任务总耗时和 token 开销。

重复运行用于估计模型和系统不稳定性，不能把同一场景的多次运行计成多个独立场景。

## 晋级规则

候选只有在以下条件同时满足后才能进入 `frozen/`：

- 用户评审通过；
- 上游来源和 derivation 完整；
- 自然多轮提示、父域策略、子域 P0、可变 child rule、正反 probe、oracle 和 evaluator 齐全；
- 合同测试和冻结清单通过；
- 候选、静态验证、内核效果和任务完成分别记录。

## 克隆后验证

需要 Python 3.11+：

```bash
python benchmark/verify.py
```

该入口验证上游快照、冻结清单、五场景合同、native evaluator 和 provenance v2 拒绝合同。模型调用、Task Agent 执行和 ActPlane 特权 mutation probe 需要各自环境；本地验证不会把它们报告成新的端到端结果。
