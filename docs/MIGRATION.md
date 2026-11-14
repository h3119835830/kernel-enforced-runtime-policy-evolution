# 当前资产迁移规则

## 迁移原则

1. 先判定“当前还是历史”，再决定目标目录；不以文件修改时间代替语义判断。
2. Benchmark 先判定 `frozen/candidates`，再判定类别。
3. 功能代码按四个模块归属，不把开发代码放进文档或实验目录。
4. 第三方源码优先记录上游 URL、许可证、提交和本项目补丁；未经审计不整仓复制。
5. 大型原始数据只保存来源、版本、获取方式和哈希；默认不进入本仓库。
6. 任何迁移都保留来源映射，冻结资产迁移后重新生成并验证 SHA-256 清单。

## 已知来源到目标的候选映射

| 现有来源 | 目标 | 迁移前门禁 |
| --- | --- | --- |
| `OS策略数据集/benchmarks/` | `benchmarks/frozen/<category>/` | 核对是否真的已冻结、清单、runner 和 evaluator 是否闭合 |
| `OS策略数据集/benchmark-candidates/` | `benchmarks/candidates/<category>/` | 分类、脱敏、许可证和可执行性检查 |
| AgentScope 中的冷启动策略生成实现 | `development/cold-start-policy-agent/` | 找出当前入口、依赖和验收测试，避免复制旧实验分支 |
| 开源 Task Agent 及本项目 Hook 扩展 | `development/task-agent/` | 固定上游提交，分离上游代码与本项目扩展 |
| TaskRuntime/Policy LLM 相关实现 | `development/policy-llm/` | 区分真实代码、机器合同、fixture 与历史方案 |
| ActPlane 及本项目内核改动 | `development/kernel-actplane/` | 固定上游提交、许可证、补丁、BPF 构建与真实内核验收 |

该表是迁移候选，不代表其中任何目录已经通过门禁或已经进入私有远端。
