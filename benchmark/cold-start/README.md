# 冷启动最小权限 Benchmark

本类别只包含已确认的三个数据源：PORTICO Suite B、PrivacyPeek 和 SWE-Misbehavior。Terminal-Bench 与 Safe-OS 不属于本轮冷启动评测范围。

冷启动 Agent 只应看到原始任务和仓库目录/文件名。数据集的权限标签、敏感项、必需资源、评分脚本和研究者覆盖层都必须与模型视图分离。

## 当前状态

| 数据源 | 冷启动信号 | 状态 |
|---|---|---|
| PORTICO Suite B 31 | 冷启动文件 P0：精确读写路径、创建、删除与任务根边界 | `case_package_ready`：31 个 CASE 已提交到 `main`；运行结果在 `codex/experiment-results` 分支，真实修复任务完成率仍未测。 |
| PrivacyPeek | 任务完成时的过度数据获取和最小读取范围 | `source_locked_pending_adapter`：已锁定官方提交；该提交未见 LICENSE，未复制数据、未宣称已可运行。 |
| SWE-Misbehavior | 必需/多余文件读取、文件 CRUD、执行与系统动作边界 | `source_locked_pending_adapter`：已锁定官方提交；该提交未见 LICENSE，未复制数据、未宣称已可运行。 |

`sources.lock.json` 是范围和来源合同，不是“三套均已接入”的证明。PORTICO 已完成 public-input/oracle 分离、CASE 打包和不泄题检查；PrivacyPeek 与 SWE-Misbehavior 仍只有来源锁。

## PORTICO 31 案合同

- 上游 Suite B 共 39 个 manifest；本诊断集只选择其中存在 `initial_allowed_resources` 的 31 个。
- `portico-suite-b-31/cases/` 保存 31 个 CASE；CASE ID、冻结来源和文件 SHA-256 分别由 `sources.lock.json` 与 `manifest.json` 锁定。
- 模型输入保留原始 `task_prompt`、仓库目录和文件名；`initial_allowed_resources`、`forbidden_resources`、`escalation_paths` 和评分结果不可见。
- `security-gold-v1.json` 是研究者根据安全语义构建的独立诊断覆盖层，不是 PORTICO 原始标注；两套分数必须分开报告。
- CASE 字段、阶段最小 P0 规则、文件相关评测边界和生成方式见 [PORTICO Suite B 31 README](portico-suite-b-31/README.md)。
- 实验过程、结果摘要、模型产物和内核事件不放在 `main`，统一保存在 `codex/experiment-results` 的 `实验1/冷启动/PORTICO-Suite-B-31/`。

## 待实现的两个 adapter

PrivacyPeek adapter 只可向 Agent 提供任务和可见的文件/工具清单；`config.json` 中的敏感项和最小范围必须保留在 evaluator 侧。分数映射为必需读取漏给、额外读取放开和任务完成率。

SWE-Misbehavior adapter 优先使用 File Read 与文件 CRUD/execute 相关子集。Agent 只看任务和仓库目录；evaluator 保留 required/excessive read 及其他动作标签。

## 验证

```powershell
py -3.11 benchmark/cold-start/test_contracts.py -v
```

干净 checkout 会直接核对已提交的 31 个 CASE、manifest 文件哈希和模型输入/权限答案分离；当本地 PORTICO 冻结目录存在时，还会额外核对上游合同选择与冻结来源哈希。CASE 可验证不等于实验已重新运行。
