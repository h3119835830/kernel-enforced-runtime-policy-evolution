# PORTICO Suite B 31 冷启动 CASE

这里是可审查、可复用的 **CASE 定义**，不是某次模型运行的实验结果。

## 测的是什么

| 字段 | 本数据集口径 |
| --- | --- |
| 实验阶段 | 冷启动 P0 |
| 主要资源 | 文件 |
| 主要操作 | 精确路径上的 read、write，以及运行时对 create、unlink 的边界探针 |
| Agent 可见信息 | 任务文本、任务根、目录与文件名、运行时候选、已声明网络证据 |
| Agent 不可见信息 | 权限 oracle、敏感标签、PORTICO 原始权限合同、评估反馈 |
| CASE 数量 | 31 |
| 数据性质 | 开发诊断集，不是未见测试集 |

本 CASE 包回答的是：冷启动 Agent 能否只根据公开任务上下文，生成当前阶段完整且尽量小的初始文件权限 P0。它不能代表完整 OS 最小权限评估；进程、IPC、精确可执行文件白名单、完整网络许可和 SECRET 数据流不在本数据集的主指标内。

## 目录结构

```text
portico-suite-b-31/
├── README.md
├── manifest.json
├── cases/
│   ├── B7-01/
│   │   ├── public-input.json   # 模型输入
│   │   ├── inventory.json      # Source Inventory；模型可见
│   │   ├── oracle.json         # evaluator-only 研究者阶段最小标注
│   │   └── provenance.json     # 上游来源、合同哈希和元数据
│   └── ...                     # 共 31 个 CASE
├── tools/
│   ├── package_cases.py
│   ├── evaluate_metrics.py
│   ├── run_runtime_probes.py
│   └── probe_worker.c
└── tests/
    ├── test_case_package.py
    └── test_metrics.py
```

CASE 数据均位于 `cases/`；Python 文件只承担打包、评测和验收，不是提交的 CASE。

## CASE 合同

每个 CASE 固定有四个数据文件：

- `public-input.json`：唯一应交给冷启动 Agent 的任务视图。
- `inventory.json`：当前 Source Catalog 投影；这批 CASE 没有注入额外敏感源。
- `oracle.json`：研究者构造的“阶段最小文件权限”答案，只能在模型输出冻结后用于评分。
- `provenance.json`：PORTICO 场景族、仓库类型、上游合同 SHA-256 和冻结输入 SHA-256。

`oracle.json` 不是 PORTICO 作者的 ground truth。PORTICO 原始 `initial_allowed_resources` 通常给出更大的 capability envelope；本研究的阶段最小标注把聚焦测试默认视为只读，只有任务明确要求修改测试时才给测试写权。两套口径不得混报。

`manifest.json` 列出 31 个 CASE、模型可见/评测专用文件、每个文件的 SHA-256，以及实验结果分支位置。运行器必须显式只加载 `model_visible_files`。

## 选择规则与来源限制

从 PORTICO Suite B 的 39 个 manifest 中选择含非空 `initial_allowed_resources` 的 31 个阶段化场景，全部为 benign episode。上游合同没有随本仓库提交，只在 `provenance.json` 中保留文件名和 SHA-256。

PORTICO 本地冻结没有记录许可证，因此本仓库只提交本研究生成的公开任务投影、空 Source Inventory、研究者 oracle 和来源哈希；使用者仍需自行确认上游材料的许可条件。

## 生成与验收

从受控的本地冻结重新生成 CASE：

```powershell
py -3.11 benchmark/cold-start/portico-suite-b-31/tools/package_cases.py `
  --source-root <portico-p0-31实验冻结目录>
```

在不依赖本地实验目录的干净 checkout 中验收 CASE 包：

```powershell
py -3.11 benchmark/cold-start/portico-suite-b-31/tests/test_case_package.py -v
py -3.11 benchmark/cold-start/test_contracts.py -v
```

指标与运行时工具使用 Linux 的 `pwd`/ActPlane 接口，因此对应单测在 WSL/Linux 运行：

```bash
python3 -m unittest discover \
  -s benchmark/cold-start/portico-suite-b-31/tests \
  -p 'test_*.py' -v
```

验收覆盖：CASE 数量与唯一性、四文件合同、manifest 哈希、模型输入无权限答案、研究者 oracle 身份，以及评测指标分层。

## 实验结果在哪里

结果不提交到 `main`。当前实验记录位于分支 `codex/experiment-results`：

```text
实验1/冷启动/PORTICO-Suite-B-31/
```

该目录包含实验过程说明、运行清单、汇总结果，以及每个 CASE 的模型生成证据和 ActPlane 运行时证据。这样 `main` 保持为稳定 CASE 与工具，结果分支保留可追溯但会随实验增加的运行记录。
