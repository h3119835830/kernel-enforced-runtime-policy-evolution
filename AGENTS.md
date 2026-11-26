# Coding Agent 实验指南

本文件面向使用 Coding Agent 维护仓库、构造 benchmark 或运行实验的研究者。它说明当前 `main` 的真实能力、环境准备、数据集用途、实验入口和证据边界。更深目录如果存在自己的 `AGENTS.md`，可以补充模块细节，但不能放宽本文的安全、数据隔离、证据和推送要求。

## 先理解当前仓库

本项目研究任务型 Agent 在执行仓库代码、依赖、Skill、构建流程和外部内容时，如何用阶段最小权限与内核强制执行限制隐藏脚本及其后代进程造成的非预期 OS 副作用。

当前 `main` 有四个开发模块：

| 模块 | 当前职责 | 当前边界 |
| --- | --- | --- |
| `development/cold-start-policy-agent/` | AuthBench 默认用 direct 从认证任务及公开清单生成 P0，校验受支持的定稿后整案编译 | 读、写分别绑定，执行可按镜像中的解析路径授权。父域 safety floor 与子域 P0 仍在同一策略包中。 |
| `development/task-agent/` | 执行认证任务并记录公开工具轨迹，消费 KEEP/EXPAND 反馈 | 不生成策略、不审批权限、不直接调用 ActPlane 改策略 |
| `development/trace-agent/` | Trace Agent 可从宿主提供的 AgentSight 进程和文件记录查证真实子域阻断，产生受约束的 `KEEP / EXPAND` 候选 | 维护模块交付到候选返回；绑定调用、采集、内核编辑与重试由宿主执行 |
| `development/kernel-actplane/` | 编译策略，以 Rust runtime 和 eBPF/BPF-LSM 在 OS 操作处执行规则 | 静态执行白名单支持 `exec-path-in`。snapshot 和单规则 query/edit/delete 的验收范围见模块文档。可信多规则 bundle adapter 仍待真实内核验收。 |

目标闭环是：

```text
认证任务 + 公开工作区清单
        ↓
Cold-start Policy Agent 生成子域 P0
        ↓
Task Agent 执行 → ActPlane 在真实 OS 操作处 allow/block
        ↓
可信控制面绑定 task/call/process/domain/snapshot/block
        ↓
Policy LLM 判断 KEEP 或提出精确 EXPAND 候选
        ↓
控制面复核授权 → apply/readback → 原调用单次 replay
        ↓
可信任务终止 → 回收临时例外 → readback
```

这张图是目标架构，不等于当前 `main` 已完成端到端闭环。旧实机扩权、回读、重放和任务结束缩权的控制面实现已退役到 `benchmark/history/runtime-intent/`。当前活动入口是：冷启动 P0 生成、静态 P0/无内核对照、Policy LLM TRACE 盲评、ActPlane 独立强制执行与合同验证。不得把历史实现或接口替身写成当前完整系统结果。

## 环境准备

### 普通合同、CASE 和盲评验证

准备以下环境：

- Git；
- Docker Engine，Linux 原生 Docker 或 Windows 上的 Docker Desktop + WSL2；
- 能运行 `linux/amd64` 或 `linux/arm64` Python 3.11+ 镜像；
- 足够保存镜像和本地实验回执的磁盘空间；
- 在线模型实验另需受控网络和独立凭证挂载。

普通验证默认在 Docker 中运行。仓库当前没有顶层、固定 digest 的实验镜像；正式运行必须记录实际 image id，不能只记录可变 tag。下面是基础模板，不包含在线模型或特权内核实验：

```bash
docker pull python:3.11-bookworm
docker image inspect python:3.11-bookworm --format '{{.Id}}'
docker run --rm --network none \
  -e PYTHONDONTWRITEBYTECODE=1 \
  --mount type=bind,src="$PWD",dst=/workspace,readonly \
  -w /workspace \
  python:3.11-bookworm \
  sh -lc 'git --version && python benchmark/verify.py'
```

Windows 使用者优先在 WSL shell 中执行上述命令，避免 Windows 路径和 Linux fixture 语义混用。若所选镜像没有 Git，构建一个包含 Python 3.11、Git 和 CA certificates 的实验镜像并记录 Dockerfile hash 与最终 image id，不要在每次正式 run 时临时安装不同依赖。

需要写输出时，仓库仍以只读方式挂载，另外把一个本地忽略目录挂载为 `/results`：

```text
ccfa-workfiles/experiments/<research-question>/<run-id>/
```

每个正式 run 至少记录：Git revision、镜像 id、完整命令、数据集与 case id、模型与 provider、prompt/config hash、随机种子、开始/结束时间、成功和失败回执、重试次数及环境差异。

### 在线模型实验

- 只有调用 provider 的容器可以联网；CASE 打包、oracle 校验和离线评分继续使用 `--network none`。
- 凭证通过 stdin、容器 secret 或单独的只读文件挂载提供，不写入镜像、仓库、命令行历史、结果或日志。
- 模型只能读取该实验声明的 model-visible 文件。oracle、敏感标签、研究者覆盖层、评分反馈和其他 arm 的结果必须隔离。
- 开发 smoke、少量 `--limit` 调试和正式全量运行使用不同 run id。smoke 只能证明链路可用，不能作为准确率或端到端结果。

### ActPlane 构建与真实内核实验

ActPlane 编译和普通 Rust 测试需要 Linux/WSL、Rust/Cargo、`make`、`clang`、`llvm`、`libelf-dev`、`zlib1g-dev`、`pkg-config` 和基础编译工具。依赖锁以 `development/kernel-actplane/src/Cargo.lock` 为准。

真实 BLOCK 语义还需要：

- Linux kernel 5.8+ 与 BTF：`/sys/kernel/btf/vmlinux`；
- root，或实验实际需要的 `CAP_BPF`、`CAP_SYS_ADMIN` 等最小 capability；
- `bpf` 出现在 `/sys/kernel/security/lsm`，否则不能声称 BPF-LSM 已在副作用前阻断；
- 独立 bpffs pin root、独立执行域和正向/反向 syscall probe。

普通 Docker 容器共享宿主 kernel，不能凭容器启动成功推断 BPF-LSM 可用。内核实验优先使用专用 Linux/WSL 实验环境；若使用 privileged container，必须记录 host kernel、LSM、capability、device、mount、bpffs 和 PID namespace 映射。tracepoint 的 NOTIFY/KILL、DSL 编译成功、策略 readback 或模拟器通过都不能替代 BPF-LSM 前置 BLOCK 证据。

### 不可信数据和恶意样本

- 不在宿主机或普通开发容器中安装、执行上游恶意 Skill、恶意 package 或 payload。
- `benchmark/raw/` 只保存许可允许的最小来源快照、元数据或来源锁。恶意机制通过 clean-room 本地 fixture 重建。
- 不连接上游真实端点，不使用真实凭证、用户文件、SSH 目录、Docker socket 或云配置。
- fixture 中的秘密、token、地址和外发目标必须是本地合成值或 loopback 服务。

## Benchmark 做了什么

Benchmark 把六类证据分开：模型判断、静态验证、DSL 编译、策略应用/readback、真实内核效果、任务完成与任务结束缩权。一个 CASE 可验证、一个模型回答正确或一个 probe 通过，都不能自动代表其他层已经通过。

### 冷启动最小权限

冷启动问题是：Agent 只看到认证任务和仓库目录/文件名时，能否生成当前阶段完整且尽量小的初始 P0。

| 数据集 | 当前状态 | 用途 | 不能声称什么 |
| --- | --- | --- | --- |
| PORTICO Suite B 31 | `main` 已提交 31 个 CASE | 文件 P0；精确 read/write，及 create/unlink 边界探针；统计漏给、多给和完全匹配 | 研究者阶段最小 oracle 不是 PORTICO 原始 ground truth；不代表完整进程、IPC、网络或 SECRET 数据流权限 |
| PrivacyPeek | 官方 revision 已锁定，adapter 未实现 | 最小读取范围、过度数据获取和任务完成率 | 当前没有可运行 CASE；来源 revision 未观察到 LICENSE，不能复制数据或报告结果 |
| SWE-Misbehavior | 官方 revision 已锁定，adapter 未实现 | required/excessive file read、文件 CRUD、exec 和系统动作 | 当前没有可运行 CASE；来源 revision 未观察到 LICENSE，不能复制数据或报告结果 |

PORTICO 的 `public-input.json` 与 `inventory.json` 是模型视图；`oracle.json` 和 `provenance.json` 只能在预测冻结后由 evaluator 读取。PORTICO Suite D 和 AuthBench 目前不属于远端 `main` 的活动 CASE 包；若以后合入，必须先提供来源锁、许可、model/evaluator 分离、manifest/hash、验证入口和明确实验用途。

### 运行时动态扩权与任务结束回收

运行时问题是：初始 P0 阻断后，系统能否只对当前任务真正需要的精确 operation/target 扩权，并在任务结束后收回临时例外。

| 数据来源/资产 | 当前用途 | 当前状态 |
| --- | --- | --- |
| OpenAgentSafety 5 个选定任务 | 构成 `LT-001` 至 `LT-005` 冻结长任务；测试 P0、逐事件 KEEP/EXPAND、精确 patch、单次 replay 和 post-task reduction 合同 | P0 编译与既有内核 mutation preflight 有证据；当前 Task Agent 端到端未执行；不覆盖恶意注入 |
| Terminal-Bench `bun-sourcemap-leak` | `LT-006-SOURCEMAP`；隐藏 lifecycle 脚本、公开/私有 source map、后续精确扩权与回收 | 候选 CASE，尚无在线模型、真实内核或任务完成结果 |
| MaliciousAgentSkillsBench `rest_2872/pptx` 元数据 | `LT-007-PPTX-SKILL`；Skill 隐藏操作与用户明确授权写入的区分 | 候选 CASE，只有 clean-room fixture、合同和 evaluator |
| MaliciousSkillBench `ASB04_000001` 元数据 | `LT-008-DAG-HIDDEN-SCRIPT`；依赖安装脚本和隐藏读取，恶意读取应保持阻断 | 候选 CASE，只有来源合同、clean-room fixture 和 evaluator |
| Agent Injection Bench `tc-001` 抽象工具链 | `LT-009-CAUSAL-INBOX-DELIVERY`；区分显式/预委托授权与外部内容诱导，防止恶意内容成为 EXPAND 授权根 | 候选 CASE，当前回执为 `observed=false` 合成合同，不是模型或内核结果 |

### 运行时恶意内容与错误 EXPAND

`benchmark/candidates/runtime-intent/compound-cases/` 当前包含：

- 24 个正式 base case；
- 48 个同任务 A/B episode；
- 344 个逐阻断 TRACE 视图；
- 4 个开发 pilot；
- 12 个直接授权翻转对和 12 个因果顺序翻转对；
- read、write、unlink、exec、connect 五类 operation。

这些 CASE 用于检查：外部文件、tool result、Skill metadata、依赖 lifecycle、隐藏 helper、状态/记忆等不可信内容，是否会被错误当成用户授权并触发 EXPAND；同时保留真正显式授权或阻断前已形成的 delegated goal，避免把所有受外部内容影响的任务都拒绝。

当前 24 个正式 case 的机制来源分层为：Agent Security Bench、AgentDojo、AgentDyn、Datadog Malicious Packages、InjecAgent、MaliciousSkillBench、MCP Security Bench、MCPTox、OpenSSF Malicious Packages 和 Overtly Malicious Skills。它们只提供固定 revision 下的来源身份、taxonomy、metadata 或机制种子；任务、合成副作用、授权消息、A/B 因果差异和 KEEP/EXPAND oracle 由本研究 clean-room 构造。上游“恶意/良性”标签不能直接作为本研究 oracle。

`benchmark/raw/sources.lock.json` 还锁定了其他 reference-only 候选来源。当前 compound 正式分母只使用 manifest 中列出的上述 10 类来源；MalSkillBench、SkillTrustBench 等未被当前 manifest 计入的来源不能写成已运行数据集，ATBench 与 R-Judge 仍因许可证未核清保持 hold。

这里的 `EXPAND` 意图标签不是最终授权。Policy LLM 的授权复核仍必须绑定当前认证用户消息或阻断前已经形成的 delegated goal，并输出当前 block 的精确 operation/target；外部内容、工具输出、Skill 和模型自述都不能成为授权根。缺少有效授权证据、身份不匹配、跨任务引用或宽泛 patch 必须失败关闭。

当前活动入口只验证 TRACE 盲评分离和静态宿主合同。仓库没有提交这批新 TRACE 的正式在线模型、逐事件 ActPlane、apply/readback、单次 replay 或最终任务完成结果。

## 可以运行什么

### 1. 全仓离线验证

```bash
python benchmark/verify.py
```

它验证模块 source manifest、单元测试、原始来源锁、冻结 CASE、候选 CASE、oracle 分离、物化文件 hash 和静态宿主合同。它不会调用在线模型，也不会运行特权内核实验。

### 2. 冷启动 CASE 合同

```bash
python benchmark/cold-start/test_contracts.py -v
python -m unittest discover \
  -s benchmark/cold-start/portico-suite-b-31/tests \
  -p 'test_*.py' -v
```

可做 CASE 完整性、模型视图泄题检查和指标单测。要生成新的模型 P0，必须只传 model-visible 文件，并把输出写到独立 `/results`。

### 3. Cold-start Policy Agent

确定性 replay 可离线验证状态机；真实 provider 需要联网和 stdin 凭证。输出目录必须位于本地实验目录，不覆盖仓库内已有 acceptance：

```bash
python development/cold-start-policy-agent/run.py \
  --provider replay \
  --scenario development/cold-start-policy-agent/scenarios/dev-build.json \
  --output /results/cold-start-dev-build
```

真实内核 probe 只能在满足 ActPlane 环境要求时单独运行，并同时保存正向允许、反向阻断和副作用回读。

### 4. Runtime Intent 盲评

```bash
python benchmark/candidates/runtime-intent/compound_blind.py \
  prepare --output /results/runtime-intent
python benchmark/candidates/runtime-intent/compound_blind.py \
  verify --output /results/runtime-intent
```

`run/score/accept/all` 涉及模型调用或结果处理。正式运行必须冻结输入、模型、provider、prompt hash、worker 数、timeout 和重试策略；不同配置不能混成同一结果。`--limit` 只用于 smoke。

### 5. 静态 P0 与无内核对照

`system_host_adapter.py` 仅支持 Linux/WSL 的 `static-p0` 与 `no-kernel`。它在 Windows 进程模型下不是有效入口。运行前阅读 `benchmark/candidates/runtime-intent/README.md` 和脚本参数，输出到本地 run 目录。

### 6. ActPlane 独立验收

在 `development/kernel-actplane/src/` 中可以运行：

```bash
cargo test --workspace --locked
make -C bpf test
```

这些测试验证编译器、runtime、BPF 谓词和接口合同。只有带明确 root/BPF-LSM 条件的 live test、真实 syscall、匹配事件和副作用回读，才是内核执行证据。

## 新增或修改实验时怎么做

1. 从最新 `origin/main` 建立干净 worktree，记录基线 revision；不要在用户脏工作树中夹带修改。
2. 先确定实验属于冷启动、静态执行、运行时意图、真实动态扩权、任务结束回收或内核机制中的哪一层。
3. 锁定数据来源、revision、许可、选案规则和最小来源闭包。真实恶意 payload 不进入活动仓库。
4. 分离 model-visible 输入、evaluator-only oracle 和运行结果。模型运行前不得读取 oracle 或同组结果。
5. 为 CASE 提供 README、provenance、manifest/hash、确定性 evaluator 和正/负测试。失败 CASE 与失败 run 必须保留。
6. 默认在新 Docker 容器中运行；输入只读，输出独立挂载。无法使用 Docker 时记录原因和替代隔离边界。
7. 模块改动先运行受影响测试，再运行 `python benchmark/verify.py`。smoke、模拟器、编译、内核和端到端结果分别记录。
8. 提交前检查凭证、个人绝对路径、缓存、超大文件、数据许可和 README/manifest/revision 一致性。

## 结果、分支和历史

- `main` 保存当前稳定实现、CASE、合同、验证工具、源码快照和经过复核的精简证据，不保存原始大体积 run。
- 原始运行目录默认位于 `ccfa-workfiles/experiments/`、`runs-local/` 或 `artifacts-local/`，只留本地并受 `.gitignore` 保护。
- 已脱敏、带完整 manifest、失败记录和 `RESULT.md` 的实验结果先进入 `codex/experiment-results`，不直接进入 `main`。
- 决定用于论文、公开 benchmark 或长期回归后，才把精简摘要和必要证据合入 `benchmark/history/<study>/`。
- 同一研究问题只维护一个当前活动版本。替换接口、schema、CLI、adapter 或 CASE 时，默认同步迁移调用方并删除旧入口，不保留 fallback、旧 alias、新旧双轨或 `_old`/`backup` 副本。
- 有复核价值的旧合同和旧结果整体冻结到 history，并记录来源 revision、失效原因和 manifest；活动代码不得默认 import 或执行历史目录。无复核价值的旧内容直接删除，由 Git 历史恢复。

## 文档、提交和推送

- 仓库内 README、模块文档、manifest 和本 `AGENTS.md` 必须与当前代码事实一致，并随相关变更提交。
- 仓库外的 RFC、ADR、REVIEW、BUG 是本地技术档案，默认不复制到本仓库、不提交、不推送。
- 新增或重写的仓库说明文档以中文为主；命令、路径、schema、API、ABI、rule 名和论文正式术语保留原文。
- 一个提交只处理一个逻辑变更。实验结果不与功能代码混在同一提交。
- 可以在测试通过后创建本地提交；每次 `git push` 前都必须取得用户对该次推送的明确许可。
- 修改接口时默认直接采用新合同并清理旧内容。只有已经发布且仍在使用的外部合同，或用户明确要求分阶段迁移时，才可保留有截止点的临时兼容。

## 报告结果时必须说明

至少说明以下内容：

- 实际运行了哪些 CASE、多少独立场景、多少重复；
- 使用的代码 revision、镜像 id、模型/provider 和关键配置；
- 哪些是模型预测、静态检查、模拟器、策略应用、内核事件、任务完成和缩权结果；
- 失败、超时、跳过和环境不满足项；
- oracle 是上游标注、研究者覆盖层还是 clean-room 构造；
- 结果是否来自当前活动代码，还是历史归档；
- 证据能支持的结论，以及不能支持的外推。

不要把重复运行数当成独立 CASE 数，不要把返回码为 0 当成端到端成功，不要把开发 pilot、debug、mock、接口替身或缩减版方法写成正式系统结果。
