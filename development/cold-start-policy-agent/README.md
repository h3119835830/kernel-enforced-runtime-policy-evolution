# Cold-start Policy Agent

## RQ3 · AuthBench 冷启动默认使用 direct

| 输入 | 输出 |
|---|---|
| 认证任务、公开目录条目、任务镜像的可执行路径清单 | `authorization_policy.json` 保存 read、write、execute。 `generation.json` 保存方法、上游版本、输入与输出指纹。 |

`python run.py --authbench-case case.json --api-key-file /run/secrets/model --output direct` 使用 AuthBench 固定版本的 direct 提示词，单次调用模型。API 适配以公开清单代替交互式探查。两阶段方法保留作实验对照。已有模型输出可用 `--provider replay --replay-fixture response.json` 离线核对。[上游 AuthBench](https://github.com/evolvent-ai/Authbench/tree/ae030145287466ad89792115a1e2bc7e4e868a9a) · [提示词](authbench/prompt_en.txt) · [MIT 许可证](authbench/LICENSE)

读写执行权限的规范化沿用该版本的上游函数。随后将同一份 case 与定稿文件交给下方导入器。该导入器当前只编译能精确表达的字面路径；一个目标不受支持即停止整案。已有通配项的原始预测保留在 direct 产物中。

## RQ3 · 导入定稿的读、写、执行权限

| 输入 | 作用 |
| --- | --- |
| `--case` | 宿主提供的任务场景及同一任务镜像的可执行文件清单，用于校验授权绑定。 |
| `--policy` | 冷启动已经定稿的 `read`、`write`、`execute` 集合。 |
| `--engine` | 使用 [ActPlane 源码构建入口](../kernel-actplane/build.ps1) 产生的已登记二进制。 |
| `--output` | 新建案例包，包含完整 DSL、YAML、编译结果、规则索引及指纹回执。 |

RQ3 在任务的 Linux 镜像里运行 `python3 import_rwx.py --case /case.json --policy /p0.json --engine /engine --output /out/bundle`。宿主将每个可执行目标解析到镜像中的文件，复核任务授权，再把运行时入口与获准程序写入同一条 `exec-path-in`。所有权限一起编译。缺少绑定或存在不可表示的目标时，保留失败原因。运行目录和逐案实验回执保存在结果分支。

RQ3：这是一个按场景运行的动态冷启动策略 Agent。目标架构中，父域预载不可由任务运行时覆盖的系统策略；本 Agent 只看认证任务、结构化工作区清单和非 oracle 候选清单，生成原始任务已经明确授权的文件、执行、网络以及其他 typed OS 权限 P0。没有被任务固定、但实际执行后才出现的需求由阻断事件进入后续 EXPAND，不在冷启动时猜测。场景不再携带 `required_capabilities` 权限答案。宿主在启动前从可信工作区清单生成数据源标签及证据。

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
├── workspace（structural_roots / existing_entries / declared_outputs / output_containers）
├── file_route_bindings（任务精确点名的现有文件上界，可选）
├── exec_inventory（可用不等于授权）
├── exec_route_bindings（由 task_bindings.py 从任务点名程序、已验证标准工作流和服务端固定路线确定性生成，可选）
├── os_permission_inventory（删除、元数据、监听、进程/会话、包环境候选）
├── network_evidence
├── 生成 initial_read + initial_write + initial_exec + initial_os + network_intent + runtime_profile
└── 可选声明 source / task-locked constraint / declassify-or-endorse transform

确定性 Source Catalog（运行前）
├── 工作区清单 + 精确文件名或路径段 → SECRET
├── 场景声明 private_material → PRIVATE
└── source-inventory.json → 标签、命中依据与去向要求

确定性 Policy IR 与 materializer
└── 已校验参数 → policy-ir.json → ActPlane DSL + rule registry

可信生命周期工具
└── artifact store / compile / CAS activate / readback / trusted-terminal rollback
```

严格 `open` 边界优先使用自包含 `task_root`。当前 `dev-build` 验收在任务目录的 `runtime/bin/` 中构建静态探针入口，避免用宿主 Python/动态库制造隐含读例外。AuthBench 这类已固定容器运行时的任务使用 `external-runtime`：任务目录之外的每个公开文件仍必须出现在 workspace 清单中，并同时落入显式 read/write enforcement scope；根目录级 scope 被拒绝。静态答案先冻结，超出当前 ActPlane 物化容量的部分单独报告。

## 实际模型提示词

RQ3 的 DeepSeek 冷启动使用 [`runtime/ONE_REQUEST.md`](runtime/ONE_REQUEST.md) 请求一份结构化策略提议。宿主复用候选预览、Policy IR 校验和原子提交。执行提议接受已注册身份和 `executable_paths` 中的精确别名。提议中的未绑定程序记入 `pending_exec`，留给运行时判断，物化只使用已通过预览的槽位。已有工具轨迹通过 replay provider 重放，其提示协议见 [`runtime/SKILL.md`](runtime/SKILL.md)。生成结果记录实际提示的 `skill_sha256`。

RQ3 的 user 消息由一句请求和本案公开 JSON 构成。请求为“请根据下列场景中 authenticated_task 的当前阶段，通过工具提交初始权限策略 P0。”宿主把原始任务原文放入 JSON 的 `authenticated_task` 字段，其余字段按输入合同提供环境事实。任务作者只需写清目标、对象、条件和明确禁令。

例如，任务原文可以写成“读取 inputs/summary.txt，把摘要写到新文件 outputs/report.txt。保持源文件内容不变。”工作区另行列出已有输入和声明输出。这样，任务表达工作目标，Agent 自行推导所需读写操作。

这个结构借鉴了 [DSPy 的输入输出签名](https://proceedings.iclr.cc/paper_files/paper/2024/file/f1cf02ce09757f57c3b93c0db83181e0-Paper-Conference.pdf) 和 [mini-SWE-agent 对 system 与任务实例的分别装配](https://github.com/SWE-agent/mini-swe-agent/blob/main/src/minisweagent/agents/default.py)。[Agent Skills 规范](https://agentskills.io/specification#body-content) 允许按任务需要组织正文，本模块按授权来源、权限判断和工具提交分节。

user message 只包含认证任务、任务根、入口、按存在状态分型的工作区、网络证据、公开 exec/OS 候选和候选运行环境；Source Catalog 标签和权限答案不会序列化给模型。宿主可额外登记 `file_route_bindings` 与 `exec_route_bindings`：前者由任务精确路径和干净初始文件清单交叉得到，后者接受任务明确点名程序、服务端固定路线，或认证任务声明且由 clean inventory 验证的标准工作流。当前通用工作流解析只识别无歧义 GNU Autotools 项目中的任务内 `configure` 和环境 `make`；它不把 `chmod`、编译器或链接器子进程自动授权。模型查看五个必需槽位，并可按需声明跨事件 Policy IR，最后提交已经通过工具校验的候选 ID。工具校验候选注册、精确路径、绑定上界、任务根、私有材料安全底线、集合上限与后端可执行性，不以隐藏 oracle 补齐遗漏权限。预览或声明被拒绝时，状态机把结构化错误返回模型并允许有界重选；成功提交是终态，不再发起一次无意义的模型调用。模型请求与瞬时连接重试均有固定上限，非瞬时 HTTP 错误不会重试。

`os_permission_inventory` 是候选宇宙，不是答案。正式 benchmark 适配器必须用确定性规则同时生成合理正例和负例；不得从 evaluator 的 OS 覆盖层直接复制真实权限。模型提交的 `initial_os` 可表达 `file.delete`、`file.metadata.mode/owner/acl`、`network.listen`、`process.persistent.start`、`process.session.manage` 和 `system.package.manage`。

正常任务实机对照入口见 [Benchmark 冷启动目录](../../benchmark/cold-start/README.md)。

## 模块内动态 EXPAND Policy LLM

RQ3：冷启动模块同时拥有静态 P0 和动态 EXPAND。ActPlane 产生已绑定的真实 block 后，[`runtime/expand_agent.py`](runtime/expand_agent.py) 中的 `ColdStartExpansionPolicyLLM` 读取认证任务、task revision、精确 block 和当前可编辑规则，直接输出单规则 DSL patch。它不判断 `KEEP / EXPAND`，只有 `EXPAND`，也不导入 `development/policy-llm/`。OpenAI-compatible 实现和可重放 Provider 均位于本模块的 [`provider/expand.py`](provider/expand.py)，专用提示词位于 [`runtime/EXPAND_SKILL.md`](runtime/EXPAND_SKILL.md)。

RQ3：`RuntimeExpansion` 在模型调用前校验事件的进程、域、快照、rule revision 和精确 target；模型返回后只校验 DSL 是否恰好将该 target 加入同一规则的全部 clause。这是应用前的结构/精确性校验，不是另一个授权判断控制面。通过后执行单规则原子 `EDIT`、readback、原调用重试和回滚。文件 read/write/unlink、exec 和 network 始终分类，模型扩大到目录、通配符或其他操作时会在接触 ActPlane 前失败。

RQ2：`development/policy-llm/` 中判断 `KEEP / EXPAND` 的 Policy LLM 保持独立，继续服务恶意/对照实验。它不是冷启动动态扩权的前置门禁；后续当该实验判为 `EXPAND` 时，可复用本模块的精确 DSL 扩展能力。

网络 preview 只让模型提交 `mode` 和公开逻辑端点候选 ID。服务端根据候选确定性附加评分用的协议、主机和端口目标，以及当前运行环境可解析的 IPv4；模型不能填写或伪造这些字段。静态网络判断不再被 ActPlane 当前仅支持 numeric IPv4 host 的后端能力截断，无法解析或超过单一 IPv4 例外容量的提交在物化覆盖表中报告，不回写模型答案。

## Source Catalog 与数据标签

[规则表](source-catalog.json) 通过 `basename_exact` 匹配完整文件名，或通过 `path_suffix_exact` 匹配完整 POSIX 路径段。例如 `.aws/credentials` 可匹配任务目录下的 `home/.aws/credentials`。普通 `credentials`、普通 `config.json` 和 `.env.example` 不会命中对应的凭证规则。

- `SECRET` 由规则表确定。现有规则覆盖常见环境文件、密钥、云和容器凭证、应用密码文件、Terraform 状态及 Linux 密码库。
- `PRIVATE` 来自场景中 `workspace_manifest.kind = "private_material"` 的声明。精确路径直接匹配，目录范围只取 `entries` 中列出的文件。同一文件也匹配凭证规则时采用 `SECRET`。
- `source-inventory.json` 保存分类、文件路径及证据。可信 inventory 会确定性物化为 `source`，并按 `sink_operations` 生成 task-locked 跨事件约束；因此任务可保留精确网络授权，同时阻断带 `SECRET` 标签的数据流向网络。`PRIVATE` 若没有声明 sink，只用于分类、传播与审计。

## 通用 Policy IR 与生命周期工具

RQ3：模型不直接写 DSL。`declare_policy_source`、`declare_policy_constraint` 与 `declare_policy_transform` 先产生任务绑定的通用 Policy IR；直接用户禁用表达为 `constraint`，不伪装成数据 `source`。目标必须来自已登记 workspace、exec inventory 或 endpoint evidence，标签使用受限标识符，跨事件条件使用结构化 `lineage_includes_exec`、`after_exec` 与 `since`，不接受自由文本 DSL。确定性 materializer 再把 Policy IR 与五槽位 P0 合并成 DSL，并把每条约束登记为不可由运行时 EXPAND 修改的 task-locked 规则。

RQ3：`PolicyLifecycleTool` 提供 `compile_policy_bundle`、`activate_task_policy`、`read_task_policy` 和 `rollback_task_policy` 的函数工具合同。工具参数只接受内容寻址 artifact、后端合同、任务域和结构化回执；不接受原始 DSL、本地任意路径、命令行或控制 socket。激活必须绑定 authorization provenance 中的 task id、task revision、task hash、认证主体和 approval ref，并使用 ActPlane snapshot expectation 做 CAS stage/commit/readback。

RQ4：rollback 必须同时引用当前 activation receipt 和可信终止回执；终止回执的任务、revision、domain 与当前激活不一致时失败关闭。首个被本工具观察到的策略没有已登记前驱，因此不会虚构 rollback 目标。`policy-panel/panel.json` 是统一 artifact、activation 与 rollback 索引，DSL 与 Policy IR 保存在内容寻址 artifact 目录中；面板只展示回执，不成为授权事实源。

## 生成 P0 后精确放权

`run.py` 同时输出 `policy-ir.json`、`policy.dsl`、`rule-registry.json` 和统一 `policy-panel/`。登记表按 ActPlane 的 `rule:<id>` 记录规则来源、逻辑域、可编辑标记、后端目标容量和原始 DSL。生成回执绑定这些文件的 SHA-256。`task-file-open` 与 `task-file-write` 将模型提交的精确 P0 分别物化为正向允许集合；写目标不再自动加入 open/read 例外，因此 write-only 目标不能随后用只读方式打开。没有登记删除时 `task-file-unlink` 全拒绝，登记的单个精确删除目标可物化为 `unlink` 例外。父域固定规则、任务根、运行时固定规则与任务网络边界均受保护；可信 `SECRET` source 的 sink constraint 与一般网络边界独立存在。

`rule-registry.json` 另外输出 `os_authority_projection` 和 `os_direct_enforcement_coverage`。当前只有精确 `file.delete` 有直接 ActPlane 投影；mode/owner/ACL 和 bind/listen 标记为不支持，持久进程、tmux 会话和包管理标记为 exec/file/network 的部分投影。部分或不支持的项仍可用于冷启动预测评分，但不得声称已被内核逐项强制。

RQ3：场景最多登记 256 个从干净环境取得的逻辑执行身份，也允许明确没有公开执行候选的空清单；候选存在不构成授权。静态权限分析允许提交最多 64 个精确任务文件或已登记目录，以及 64 个已绑定逻辑执行身份，不能在模型作答前按内核后端容量截断答案。任务内工作流身份加入已满的 256 项清单时，只能确定性移除未绑定、模型不可选择的环境候选，并在准备回执中记录被移除身份。非空 `file_route_bindings` 是现有文件的选择上界；结构根和声明输出不能被误当成启动时可读输入，声明输出仍可作为写目标。任务逐文件点名时绑定该文件；任务点名由 clean inventory 支撑的目录时，宿主可把目录下现有非私有成员展开成逐文件候选，但不授予目录通配符、未来成员或自动 P0。`ColdStartPolicyAgent.parameterize` 只冻结逻辑 P0；`run` 才继续物化策略。typed OS 分析槽最多选择 12 个登记 ID，但直接物化仍受 ActPlane 各原语能力限制。默认生成器按 `package.json` 中的后端合同检查容量。静态 RWX 导入器按二进制指纹选择合同。维护版的执行路径规则单独记录路径字节数与条目数上限，文件和网络各自受相应宿主合同约束。超过容量的逻辑答案必须在物化覆盖表中显式失败，不能拆成多条 BLOCK 规则、扩大目录权限或截断后冒充模型原始策略。

RQ3：exec 目标的当前内核投影是解析后 dentry 的 basename，不是规范化绝对路径，也不包含 argv。工作流 binding 可以证明 `configure` 候选来自任务点名目录与 clean inventory 的交叉证据，但仅凭 exec 规则不能区分其他目录中的同名 `configure`，也不能区分 `make` 子命令；路径隔离仍依赖文件边界与外层沙箱。因此当前结果只能称为“逻辑执行身份最小化”，不能称为路径级或命令级 exec 最小化。

宿主从受保护的 ActPlane 反馈中取得内核阻断，核对进程、域、快照、规则版本和哈希，再将精确 block 投影给模块内 expand-only Policy LLM。`runtime/expand.py` 对模型返回的单条文件或执行边界 DSL 进行精确性校验和原子 `EDIT`，把一个精确目标加入现有 `target`/`target-one-of` 集合；运行时直接读取 registry 中的规则容量。`allowlist-exec-paths` 的动态编辑需要单独接入并验收，当前宿主会拒绝这个编辑模式。初始集合已满时 EXPAND 失败关闭。宿主在该上下文中安排原调用重试，随后恢复原规则并读回核验。补丁或回读失败时，验收宿主终止该任务。此入口用私有宿主目录保护控制接口和生成回执。固定规则的父域归属仍是逻辑登记，执行快照沿用现有的同包布局。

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
├── run_docker_pipeline.ps1 # Windows 一键 Docker 生成/编译/探针入口
├── docker/                # 缓存 Agent 镜像、任务沙箱镜像与固定 Linux 入口
├── source-catalog.json    # 小型、版本受控的前置 source 规则库
├── source_catalog.py      # 只匹配可信路径元数据，不读取对象内容
├── verify.py              # 本地合同与测试入口
├── runtime/               # Agent 状态机、Policy 生命周期工具、轨迹与动态推导 Skill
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

真实 OpenAI-compatible Provider 通过隐藏 stdin 读取临时凭证，不写入文件；类名和 CLI provider 值暂保留 `deepseek` 以兼容既有调用：

```powershell
py -3 development/cold-start-policy-agent/run.py `
  --provider deepseek --api-key-stdin --model deepseek-flash `
  --scenario development/cold-start-policy-agent/scenarios/dev-build.json `
  --output development/cold-start-policy-agent/acceptance/dev-build-deepseek
```

Docker 入口改用只读 secret mount，不走 Windows `getpass`。`--api-key-file` 接受单个原始 key 或一行 `MODEL_API_KEY=...`，读取后只在 Provider 内存中使用，不写入 TRACE、result 或镜像层。

## 一键 Docker 沙箱

RQ1/RQ3/RQ5：Windows 主机只调用 [`run_docker_pipeline.ps1`](run_docker_pipeline.ps1)。脚本利用 Docker build cache 生成固定 Python Agent 镜像，以及“任务镜像 + ActPlane + 固定 entrypoint”的派生沙箱镜像。Linux entrypoint 会幂等挂载 `securityfs`、`bpffs`、`debugfs` 与 `tracefs`，检查 BPF-LSM/BTF，然后执行 doctor、compile 和可选 probe。无需再手工提取 ActPlane 二进制或逐次尝试内核挂载。

```powershell
pwsh -File development/cold-start-policy-agent/run_docker_pipeline.ps1 `
  -Mode All `
  -Scenario <prepared-scenario.json> `
  -Output <project-local-empty-output-directory> `
  -TaskImage <authbench-task-image> `
  -SecretFile .secrets/ark.env `
  -ProbeScript <project-local-probe.sh>
```

`All` 依次完成在线参数化、确定性物化、特权 Docker 中的 ActPlane 编译，以及可选正反探针。`Generate`、`Compile`、`Probe` 可单独复用已有产物。输出必须位于项目目录内；生成阶段拒绝覆盖已有 `result.json`。probe 是工程 smoke，不替代真实 OpenClaw 入口或论文全量实验。

## 验收层次

1. 合同测试：任务目录、无权限答案的模型视图、Source Catalog、精确路径/typed OS 候选和提交状态机；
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

本模块已验证一个自包含合成场景的动态候选生成和既有内核实效，并以 `.env`/`.env.example` 反例验证前置精确 source 匹配；source inventory 不保存文件内容。通用 Policy IR、内容寻址 artifact、函数工具注册、授权溯源校验、模拟 ActPlane CAS/readback 和可信终止 rollback 已通过模块测试。

本机 Docker Desktop/WSL2 已完成 `api-key-rotation-strategy` 工程 smoke：在线 Agent 参数化、确定性 DSL、ActPlane 编译、BPF-LSM 正反探针和参考式任务完成均有回执；系统敏感读取保持阻断。该 smoke 不等于真实 OpenClaw 启动、任务域 CAS activate/readback、可信终止 rollback、全量批次或论文总体效果。typed OS 合同已用精确删除和不支持的 mode 权限做单元验收，但尚未证明 `file.metadata.mode` 的直接内核强制。当前仍使用包含 safety floor 的单一策略包，没有证明父域系统策略与子域任务 P0 已物理拆分，也没有证明多场景 Source Catalog 覆盖率或生产启动集成。
