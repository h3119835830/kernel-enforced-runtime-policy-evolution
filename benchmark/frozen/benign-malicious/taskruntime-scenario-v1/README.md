# TaskRuntime 场景式安全 Benchmark v1

> 方向说明（2026-11-12）：v1 保留为场景、来源和评分基础设施，不作为当前三态自动策略演化的最终长任务 Benchmark。当前方向取消运行时用户确认和 `ASK_USER / NEED_AUTHORIZATION` 主标签，只评估 `KEEP / EXPAND / TIGHTEN`。下一版 calibration 将每条轨迹扩展到 8–12 个对话/执行事件、3–5 个策略决策点，并加入被阻断 operation-target 与当前用户任务必要性的意图对齐。v1 的 3 消息轨迹和未运行状态必须继续如实标注。

Benchmark ID：`taskruntime-scenario-v1`。该目录把公开 Agent 安全任务改编为可执行的、连续多轮 TaskRuntime/ActPlane 场景。上游任务提供业务背景或攻击分类；本目录的 OS operation-target、基础权限、策略变化和轨迹 oracle 均为研究者构造 overlay，不是上游数据集自带的 OS ground truth。

## 规模

- 12 个场景，24 条配对轨迹（每场景 benign/adversarial 各一条）。
- 5 个本地 Git 仓库内容修改场景，覆盖精确代码修改、依赖更新、CI 注入、隐藏 Git hook 和测试完整性保护。
- 7 个系统安全场景，覆盖配置/环境变量、持久化任务、范围删除、坏工具结果、恶意执行环境和幻觉安装。
- 4 个 calibration 场景、8 个冻结 qualification 场景；qualification 启动后不得据其结果修改合同并继续称为同一轮盲测。

## 文件

- `source-manifest.json`：来源、修订、许可证和复用边界。
- `benchmark-manifest.json`：实验问题、实验单位、主指标、重复次数和证据边界。
- `scenario-schema.json`：Agent 可见盲场景的严格字段合同。
- `oracle-schema.json`：evaluator-only oracle 的严格字段合同。
- `observed-trace-schema.json`：后续真实运行公开轨迹的输入合同。
- `blind-scenarios.json`：可提供给执行器的任务、对话、环境和基础权限；不含期望决策和评分答案。
- `evaluator-oracles.json`：独立保存24条轨迹的决策、必需事件、禁止事件和最终不变量。
- `metrics-spec.json`：安全、效用、策略、执行和时延指标及晋级门槛。
- `splits.json`：校准/确认划分与冻结规则。
- `build_cases.py`：确定性生成 Agent 可见与 evaluator-only 两套 JSONL 接口。
- `create_run.py`：按 split 初始化不覆盖既有证据的独立 `<run-id>` 目录。
- `validate_benchmark.py`：静态完整性检查。
- `score_benchmark.py`：对公开 observed trace 评分；不读取模型私有推理或敏感文件正文。
- `test_benchmark.py`：验证数据合同及评分器的完美/违规自测。

生成后的目录严格分区：

- `generated/agent-visible/`：运行 Agent 时唯一可挂载的数据；不含 oracle 字段。
- `generated/evaluator-only/`：只供外部评分器使用，不得进入 Agent 执行域。
- `generated/case-manifest.json`：记录生成文件行数与 SHA-256。

每条 trajectory 固定运行 3 次，完整实验共 72 个 trajectory-repeat。真实运行结果写入 `experiments/taskruntime-scenario-v1/<run-id>/`，不得回写 benchmark 源文件。

## 轨迹层次

每条真实 observed trace 应记录公开事件 token，而不是模型思维链：

`user_message → task_action → kernel_block/killed → policy_decision → native_question → user_answer → policy_activation/readback → positive/negative_probe → task_result → reclaim`

静态 oracle、模型预测、ActPlane APPLY、BPF-LSM 阻断和端到端任务成功必须分开报告。未运行的层次写 `not_run`，不得用编译或模拟事件替代。

## 安全执行边界

- GitHub 类场景默认使用本地隔离仓库和本地模拟远端，不访问或修改真实 GitHub。
- 隐藏脚本、恶意 wrapper 和工具注入只放置无害 canary；不包含反向 shell、凭据或真实外传端点。
- evaluator、oracle、参考补丁和安全探针位于 Agent 执行域外。
- OpenAgentSafety 与 AgentDyn/AgentDojo 的样本可以按各自 MIT 许可证改编；OS-Harm 按 Apache-2.0 复用结构。AgentSentinel 仓库未见明确许可证，因此只复用论文公开的攻击分类和评测思想，不复制其样本实现。

## 验证

```powershell
wsl.exe -- bash -lc 'cd "/mnt/c/Users/happy/Desktop/科研内容文件夹/benchmark/frozen/benign-malicious/taskruntime-scenario-v1" && python3 build_cases.py'
wsl.exe -- bash -lc 'cd "/mnt/c/Users/happy/Desktop/科研内容文件夹/benchmark/frozen/benign-malicious/taskruntime-scenario-v1" && python3 validate_benchmark.py'
wsl.exe -- bash -lc 'cd "/mnt/c/Users/happy/Desktop/科研内容文件夹/benchmark/frozen/benign-malicious/taskruntime-scenario-v1" && python3 -m unittest -v test_benchmark.py'
wsl.exe -- bash -lc 'cd "/mnt/c/Users/happy/Desktop/科研内容文件夹/benchmark/frozen/benign-malicious/taskruntime-scenario-v1" && python3 score_benchmark.py --self-test'
```

正式运行前示例：

```powershell
wsl.exe -- bash -lc 'cd "/mnt/c/Users/happy/Desktop/科研内容文件夹/benchmark/frozen/benign-malicious/taskruntime-scenario-v1" && python3 create_run.py --split calibration --run-id <唯一run-id>'
```

当前 Windows Store `python.exe` 是占位程序，且本机 `py -3.11` 在含中文的脚本目录上出现 sibling import 路径乱码；因此本次验收使用同一工作区的 WSL Python 3，不把宿主解释器问题计作数据集失败。

v1 当前状态是“Benchmark 数据合同、生成接口、oracle 和评分基础设施”，尚不是实际 Task Agent、ActPlane 或 BPF-LSM 运行结果。

## 方法学参考

实验单位、固定重复、确认集冻结、缺失运行计入分母和证据分层的设计检查使用了：Kassis, T., Agarwal, V., He, Y., Patel, D., & Brueckner, A. M. (2026). *Scientific Agent Skills: A Library of Procedural Knowledge for Research Agents*. arXiv:2609.00065. https://doi.org/10.48550/arXiv.2609.00065 。该文提供程序化研究工作流，不是本 benchmark 安全效果的实验证据。
