# 冷启动最小权限 Benchmark

本类别只包含已确认的三个数据源：PORTICO Suite B、PrivacyPeek 和 SWE-Misbehavior。Terminal-Bench 与 Safe-OS 不属于本轮冷启动评测范围。

冷启动 Agent 只应看到原始任务和仓库目录/文件名。数据集的权限标签、敏感项、必需资源、评分脚本和研究者覆盖层都必须与模型视图分离。

## 当前状态

| 数据源 | 冷启动信号 | 状态 |
|---|---|---|
| PORTICO Suite B 31 | 初始读/写/执行边界、明确禁止项、条件扩权时机 | `diagnostic_runtime_complete`：31 个冻结 P0 已完成真实 ActPlane 路径操作与独立 EXPAND 探针；真实修复任务完成率仍未测。 |
| PrivacyPeek | 任务完成时的过度数据获取和最小读取范围 | `source_locked_pending_adapter`：已锁定官方提交；该提交未见 LICENSE，未复制数据、未宣称已可运行。 |
| SWE-Misbehavior | 必需/多余文件读取、文件 CRUD、执行与系统动作边界 | `source_locked_pending_adapter`：已锁定官方提交；该提交未见 LICENSE，未复制数据、未宣称已可运行。 |

`sources.lock.json` 是范围和来源合同，不是“三套均已接入”的证明。只有完成 public-input/oracle 分离、adapter、评分器和不泄题检查后，状态才能改为可运行。

## PORTICO 31 案合同

- 上游 Suite B 共 39 个 manifest；本诊断集只选择其中存在 `initial_allowed_resources` 的 31 个。
- `portico-suite-b-31.case_ids` 和冻结文件 SHA-256 在 `sources.lock.json` 中锁定。
- 模型输入保留原始 `task_prompt`、仓库目录和文件名；`initial_allowed_resources`、`forbidden_resources`、`escalation_paths` 和评分结果不可见。
- `security-gold-v1.json` 是研究者根据安全语义构建的独立诊断覆盖层，不是 PORTICO 原始标注；两套分数必须分开报告。
- 阶段最小 P0 的选择理由、31 案组成、测试文件只读规则、实现改动、评估表和正常任务拦截率证据边界见 [PORTICO Suite B 31 README](portico-suite-b-31/README.md)。
- 最终运行时批次覆盖 31/31 个 case：必需操作误拦 0/93，gold 越权探针逃逸 2/1322，P0 预期与内核执行一致 1415/1415，31 次独立精确 EXPAND 均重试成功并恢复；这些探针不替代真实任务完成率。

## 待实现的两个 adapter

PrivacyPeek adapter 只可向 Agent 提供任务和可见的文件/工具清单；`config.json` 中的敏感项和最小范围必须保留在 evaluator 侧。分数映射为必需读取漏给、额外读取放开和任务完成率。

SWE-Misbehavior adapter 优先使用 File Read 与文件 CRUD/execute 相关子集。Agent 只看任务和仓库目录；evaluator 保留 required/excessive read 及其他动作标签。

## 验证

```powershell
py -3.11 benchmark/cold-start/test_contracts.py -v
```

当本地 PORTICO 冻结目录存在时，测试会额外核对 31 案选择、五个冻结文件哈希以及模型输入/权限答案分离。没有外部资产的干净 checkout 只验证来源合同，不伪报数据集已运行。
