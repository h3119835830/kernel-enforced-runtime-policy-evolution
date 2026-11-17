# Cold-start Policy Agent

这是一个按场景运行的动态冷启动策略 Agent。目标架构中，父域预载不可由任务运行时覆盖的系统策略；本 Agent 根据认证任务、任务目录清单、必需正向能力和候选运行时生成子域 P0，包括任务根边界、目录内部 deny、网络意图和运行时选择。在 Task Agent 启动前，确定性 Source Catalog 还会从可信场景清单识别 `.env` 等精确对象，生成 source label 与 label-aware sink 规则；运行时不重新猜测文件类型。

系统敏感资源保护和特权程序限制属于父域，不应由模型生成，也不应作为子域 `EXPAND` 的可编辑规则。当前固定策略包仍把这些 Linux safety floor 与任务 P0 物化在同一包中，因此父/子域物理拆分是尚未完成的实现工作，本 README 不把目标架构写成已完成事实。

场景文件不包含预期 `deny_rules`、网络答案或选定 profile。确定性 replay 的期望候选单独放在 `tests/fixtures/`，真实 Provider 不读取。

## 生成边界

```text
父域系统策略（独立预载）
└── Linux safety floor：root home、系统凭证、系统配置、特权程序

子域固定策略包
├── task-root-confinement：任务目录外默认阻断 open/write/unlink
└── server-owned runtime profiles

动态场景 Agent
├── authenticated_task
├── workspace_manifest
├── required_capabilities
├── network_evidence
└── 生成 internal_denies + network_intent + runtime_profile

确定性 Source Catalog（运行前）
├── workspace_manifest exact entries
├── `.env` → `SECRET`
└── source inventory → exact source DSL + label-aware sinks

确定性 materializer
└── ActPlane DSL → compile → 正向/反向内核探针
```

严格 `open` 边界要求任务运行时自包含在 `task_root` 下。当前 `dev-build` 验收在任务目录的 `runtime/bin/` 中构建静态探针入口，避免用宿主 Python/动态库制造隐含读例外。后续 Python、Node 或 Task Agent 场景必须先提供同样的自包含运行时包，或者明确采用另一种带只读运行时例外的策略合同。

## 文件结构

```text
cold-start-policy-agent/
├── run.py                 # 单场景入口
├── source-catalog.json    # 小型、版本受控的前置 source 规则库
├── source_catalog.py      # 只匹配可信路径元数据，不读取对象内容
├── verify.py              # 本地合同与测试入口
├── runtime/               # Agent 状态机、轨迹与动态推导 Skill
├── provider/              # DeepSeek/回放 Provider 边界
├── policy_package/        # 子域 P0、运行时 profile 和 DSL materializer
├── tools/                 # 证据、可行性和子域候选校验
├── contracts/             # 场景、结果、轨迹机器合同
├── scenarios/             # 不含策略答案的任务场景
├── probes/                # 自包含正向、反向和符号链接逃逸探针
├── tests/                 # 单元测试及独立 replay 夹具
└── acceptance/            # 生成、编译和内核验收回执
```

## 运行一个场景

确定性回放：

```powershell
py -3 development/cold-start-policy-agent/run.py `
  --provider replay `
  --scenario development/cold-start-policy-agent/scenarios/dev-build.json `
  --output development/cold-start-policy-agent/acceptance/dev-build
```

真实 DeepSeek Provider 通过隐藏 stdin 读取临时凭证，不写入文件：

```powershell
py -3 development/cold-start-policy-agent/run.py `
  --provider deepseek --api-key-stdin --model deepseek-flash `
  --scenario development/cold-start-policy-agent/scenarios/dev-build.json `
  --output development/cold-start-policy-agent/acceptance/dev-build-deepseek
```

## 验收层次

1. 合同测试：任务目录、manifest、Source Catalog、正向必需能力、证据引用、候选和提交状态机；
2. ActPlane 编译：证明生成 DSL 被当前 backend 完整支持；
3. 无策略基线：正常动作和越权探针原本都可执行；
4. 内核实效：正常工作流继续成功，目录内 deny、目录外 read/write/unlink、符号链接逃逸、危险程序和网络均被阻断；
5. 效果回读：源码、配置和目录外哨兵字节不变，输出正常生成。

在具备 BPF-LSM 的 Linux/WSL 环境中，以 root 运行：

```bash
sudo python3 development/cold-start-policy-agent/probes/run_probes.py \
  --actplane /path/to/actplane \
  --policy development/cold-start-policy-agent/acceptance/dev-build-deepseek/actplane.yaml \
  --workspace /var/tmp/coldstart-dev-build \
  --outside-root /var/tmp/coldstart-dev-build-outside \
  --output development/cold-start-policy-agent/acceptance/dev-build-deepseek/kernel-acceptance.json
```

## 当前证据边界

本模块已验证一个自包含合成场景的动态候选生成和内核实效，并以 `.env`/`.env.example` 反例验证了前置精确 source 匹配；source inventory 不保存文件内容。该验收仍使用包含 safety floor 的单一策略包，没有证明父域系统策略与子域任务 P0 已物理拆分。它也没有证明普通 Python/Node Agent 的自包含打包、多场景 Source Catalog 覆盖率、真实项目任务完成率或生产启动集成。
