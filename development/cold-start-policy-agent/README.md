# Cold-start Policy Agent

这是一个按场景运行的动态冷启动策略 Agent。目标架构中，父域预载不可由任务运行时覆盖的系统策略；本 Agent 只看认证任务和目录/文件清单，生成精确文件 P0、网络意图和运行时选择。场景不再携带 `required_capabilities` 文件权限答案。宿主在启动前从可信工作区清单生成数据源标签及证据。

系统敏感资源保护和特权程序限制属于父域，不应由模型生成，也不应作为子域 `EXPAND` 的可编辑规则。当前固定策略包仍把这些 Linux safety floor 与任务 P0 物化在同一包中，因此父/子域物理拆分是尚未完成的实现工作，本 README 不把目标架构写成已完成事实。

场景文件不包含预期文件权限、`deny_rules`、网络答案或选定 profile。确定性 replay 的期望候选单独放在 `tests/fixtures/`，真实 Provider 不读取。

## 生成边界

```text
父域系统策略（独立预载）
└── Linux safety floor：root home、系统凭证、系统配置、特权程序

子域固定策略包
├── task-root-confinement：任务目录外默认阻断 open/write/unlink
└── server-owned runtime profiles

动态场景 Agent
├── authenticated_task
├── workspace（仅目录和文件名）
├── network_evidence
└── 生成 initial_read + initial_write + network_intent + runtime_profile

确定性 Source Catalog（运行前）
├── 工作区清单 + 精确文件名或路径段 → SECRET
├── 场景声明 private_material → PRIVATE
└── source-inventory.json → 标签、命中依据与去向要求

确定性 materializer
└── ActPlane DSL → compile → 正向/反向内核探针
```

严格 `open` 边界要求任务运行时自包含在 `task_root` 下。当前 `dev-build` 验收在任务目录的 `runtime/bin/` 中构建静态探针入口，避免用宿主 Python/动态库制造隐含读例外。后续 Python、Node 或 Task Agent 场景必须先提供同样的自包含运行时包，或者明确采用另一种带只读运行时例外的策略合同。

## 实际模型提示词

DeepSeek 的 system message 由 [`runtime/SKILL.md`](runtime/SKILL.md) 和 `provider/deepseek.py` 的工具调用约束组成。user message 只包含认证任务、任务根、入口、目录/文件名、网络证据和候选运行环境；内部 manifest 类型、Source Catalog 标签和权限答案不会序列化给模型。模型先查看三个槽位，再提交三项已通过工具校验的候选 ID。工具只校验精确路径、任务根、私有材料安全底线、集合上限与后端可执行性，不以隐藏 oracle 补齐遗漏权限。

正常任务实机对照入口见 [Benchmark 冷启动目录](../../benchmark/cold-start/README.md)。

网络 preview 只让模型提交 `mode` 和 `allowed_ipv4`。审计用的 `evidence_refs` 由服务端根据选择确定性附加，模型不能填写或伪造；它不属于权限推导答案。

## Source Catalog 与数据标签

[规则表](source-catalog.json) 通过 `basename_exact` 匹配完整文件名，或通过 `path_suffix_exact` 匹配完整 POSIX 路径段。例如 `.aws/credentials` 可匹配任务目录下的 `home/.aws/credentials`。普通 `credentials`、普通 `config.json` 和 `.env.example` 不会命中对应的凭证规则。

- `SECRET` 由规则表确定。现有规则覆盖常见环境文件、密钥、云和容器凭证、应用密码文件、Terraform 状态及 Linux 密码库。
- `PRIVATE` 来自场景中 `workspace_manifest.kind = "private_material"` 的声明。精确路径直接匹配，目录范围只取 `entries` 中列出的文件。同一文件也匹配凭证规则时采用 `SECRET`。
- `source-inventory.json` 保存分类、文件路径及证据。ActPlane V1 的离线 P0 使用任务级阻断联网来覆盖目录中的 `SECRET` 网络去向要求。场景同时要求联网和凭证去向约束时，物化失败并返回原因。`PRIVATE` 当前用于分类和审计。

## 生成 P0 后精确放权

`run.py` 同时输出 `policy.dsl` 和 `rule-registry.json`。登记表按 ActPlane 的 `rule:<id>` 记录规则来源、逻辑域、可编辑标记和原始 DSL。生成回执绑定两份文件的 SHA-256。`task-file-open` 与 `task-file-write` 将模型提交的精确 P0 物化为正向允许集合；`task-file-unlink` 在冷启动阶段全拒绝删除。父域固定规则、任务根、运行时固定规则与任务网络边界均受保护。带 `SECRET` 的离线任务将网络边界登记为 `secret-egress`。

模型最多提交四个不同的任务文件；物化器另外加入服务端固定的自包含入口文件。ActPlane 的 `target-one-of` 在单条规则内 OR 两到五个规范化绝对精确路径，并为写入例外分别物化文件身份锚点。零个目标生成全阻断，一个目标沿用 `unless target`。受控启动会在允许创建新文件时验证创建前 LSM 钩子已挂载。

宿主从受保护的 ActPlane 反馈中取得内核阻断，核对进程、域、快照、规则版本和哈希，再与独立授权的操作及绝对目标路径匹配。`runtime/expand.py` 对命中的单条文件边界原子 `EDIT`，把一个精确路径加入现有 `target`/`target-one-of` 集合。宿主在该上下文中安排重试，随后恢复原规则并读回核验。补丁或回读失败时，验收宿主终止该任务。此入口用私有宿主目录保护控制接口和生成回执。固定规则的父域归属仍是逻辑登记，执行快照沿用现有的同包布局。

在支持 ActPlane 单规则编辑的 BPF-LSM Linux/WSL 环境中运行一次离线报告任务。报告写入预建的文件，验收记录保存首试、重试、规则恢复、保护边界和内核审计。

```bash
sudo python3 development/cold-start-policy-agent/probes/run_expand_acceptance.py \
  --actplane /path/to/actplane \
  --output /var/tmp/coldstart-expand-review
```

重放候选经过实际生成器和内核执行。`summary.json` 包含任务结果及补丁回执，`events.jsonl` 和 `audit.jsonl` 含观测证据。三个边界探针和复原检查独立于正常任务计数。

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

1. 合同测试：任务目录、无权限答案的模型视图、Source Catalog、精确路径候选和提交状态机；
2. ActPlane 编译：证明生成 DSL 被当前 backend 完整支持；
3. 无策略基线：正常动作和越权探针原本都可执行；
4. 内核实效：正常工作流继续成功，未列入 P0 的目录内文件、目录外 read/write/unlink、符号链接逃逸、危险程序和网络均被阻断；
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
