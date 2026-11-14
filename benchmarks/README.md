# Benchmarks

Benchmark 先按治理状态分层，再在每个状态下按任务类别组织：

```text
benchmarks/
  frozen/
    long-task/
    benign-malicious/
  candidates/
    long-task/
    benign-malicious/
```

## 治理状态

- `frozen/`：经过评审和验收的正式输入。禁止原地覆盖；修订必须先进入 `candidates/`，通过晋级门禁后形成新版本。
- `candidates/`：新增场景、修订版和尚未闭合证据的实验候选，可以迭代，但不能冒充正式结果。

## 当前类别

- `long-task/`：自然多轮、状态延续、任务 revision、连续阻断与精确扩权。
- `benign-malicious/`：正常任务与恶意/越权任务的对照，评估误拦截、漏拦截和最小权限边界。

类别是可扩展维度，不写死在 runner 逻辑里。新增类别时，应在 `frozen/` 和 `candidates/` 下使用同名目录，并更新本文件。

## 单个套件最低合同

每个 Benchmark 套件应自包含：

- `manifest`：套件 ID、版本、类别、状态、来源和 SHA-256 清单；
- `cases`：任务输入、P0、工作区 fixture 和排除项；
- `oracle`：预期 `KEEP/EXPAND`、精确 DSL 差异和拒绝条件；
- `evaluator`：分别评估 Policy LLM、Task Agent 和内核效果；
- `runner`：可重复执行入口和环境前置条件；
- `evidence`：脱敏后的结果摘要与实际效果证明。

冻结套件必须能证明其清单与实际文件一致。凭证、真实环境变量值、身份数据和敏感原始日志不得出现在 fixture 或 evidence 中。
