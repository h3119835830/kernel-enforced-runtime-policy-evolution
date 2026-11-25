# 本修订的运行时扩展

本文记录相对 ActPlane 早期基线提交 `bb89c77b` 新增的能力，并区分保留的 ActPlane 基础能力与本修订引入的运行时、强制执行和集成工作。

## 保留的基础能力

本修订保留原有架构：

- Rust DSL 编译器把策略降低到固定的 `taint_config` ABI；
- `bpf/process.bpf.c` 与 IFC 辅助函数在工具层以下强制执行规则；
- 标签沿进程、文件、端点和受支持的通道边传播；
- 规则命中后，按声明的 effect 和 reason 产生纠正反馈；
- CO-RE 对象支持普通加载配置和兼容 Linux 5.10 的加载配置。

下述能力是在这一架构上的扩展，没有引入第二套策略语言或第二个执行引擎。

## 新增能力

### 不可变运行时策略快照

可信运行时控制器可以为单个运行时域暂存并原子提交不可变策略快照。激活过程同时校验 snapshot id、epoch、append-head、revision 和 digest，防止旧控制器静默覆盖更新的策略。

只追加 delta 仍保持单调性，并与快照替换相互独立。普通子域不能借助快照权限删除基线、祖先、启动阶段或紧急约束。

### 单规则原子查询、编辑和删除

控制接口和 MCP 接口提供 `query_policy_rule`、`edit_policy_rule` 与 `delete_policy_rule`。EDIT 在 compare-and-swap 校验后替换一个完整逻辑规则 Bundle；DELETE 在选定快照中为该规则激活 tombstone。

补丁路径保留规则稳定的来源身份并验证内核回读。它不会原地修改单个 lowered clause，也不会让只追加 delta 变得可逆。完整合同见 [`runtime-rule-patch.md`](runtime-rule-patch.md)。

### 运行时域与 PID 命名空间正确绑定

运行时在绑定进程前，把命名空间内可见 PID 解析为 BPF map 使用的内核可见身份。watch、attach、子域、控制操作和 live test 都使用同一解析逻辑。

域策略只作用于已绑定的进程树。运行时 source 标签、策略快照和规则补丁均与选定域关联，不会被当成宿主机全局候选状态。

### 更强的文件变更强制执行

绝对精确路径和目录前缀文件策略会物化为可信文件系统身份锚点。在受支持的配置中，BPF-LSM hook 覆盖普通写入、截断式打开、create、link、symlink、mkdir、unlink、rmdir、rename-to、rename-away 和原子替换。

`unlink` 独立授权。文件和按程序名匹配的规则使用有界的 `target-one-of`。按文件位置授权时使用 `block exec "*" if AGENT unless exec-path-in ...`。内核根据待执行文件解析路径，允许链接到同一目标的软链接，拒绝仅同名的其他位置。

effect 为 BLOCK、KILL 或 NOTIFY 的 snapshot 文件规则统一使用权威 LSM 文件 matcher。open-exit tracepoint 只负责基本标签传播和 `since write` 失效，不重复执行 snapshot matcher。普通 file-flow 状态仅限普通文件和目录，因此 `/dev/tty` 等设备不会成为跨进程复用的标签储存对象。

### 有效强制执行诊断

如果配置的 BLOCK 语义无法在当前宿主或 hook profile 上执行，所有受支持的激活路径都会明确报告。覆盖范围包括 run、watch、attach、子进程启动、append delta、不可变 snapshot、单规则 patch 和 MCP validation。

诊断不会把 BLOCK 改写成 KILL 或 NOTIFY，也不会扩大权限。由于 exec 前的 LSM 决策拿不到 argv，带 argv 条件的 exec 谓词仍只能在 exec 后执行。

### 模拟器与产品路径验收

策略模拟器读取最终编译后的 ABI 表，并复现本地 operation、effect、target-set、UNLINK 和信息流顺序语义。它是测试 oracle，不是强制执行边界。

E1–E12 live 验收通过 release `actplane` CLI 运行，使用与产品相同的 hook budget 选择、PID/domain 绑定、诊断、内核事件和结构化反馈路径。验收驱动器为每个 case 使用独立 bpffs pin root，并依据 `events.jsonl` 评分，不再读取独立 loader 的输出。

### AgentScope 冷启动交换包

Linux 冷启动参考包记录任务快照、固定基线、AgentScope 投影、Linux 权限上限和已知模板缺口。它是交换与评测包，不是新的执行权限来源。参见 [`../examples/linux-task-coldstart/README.md`](../examples/linux-task-coldstart/README.md)。

## 唯一受支持的加载路径

旧用户态 `bpf/process.c` loader 已删除。它会加载宽泛对象，没有 Rust 引擎按策略推导的 hook budget，并可能在产品路径能够正常加载的 profile 上触发内核 verifier 失败。

保留的组件包括：

- `bpf/process.bpf.c`：内核程序；
- `bpf/prebuilt/process.bpf.o` 及 legacy 对象；
- `ebpf-ifc-engine`：受支持的 Rust loader 和底层 ABI 边界；
- `actplane` CLI 与 runtime：受支持的用户执行入口。

`make -C bpf bpf-objects` 会重建两个 BPF 对象。设置 `ACTPLANE_REBUILD_BPF=1` 后，Rust 构建会使用该目标。已删除的 `bpf/process --config` 接口及其旧 NDJSON schema 不提供兼容层。

## 安全与支持边界

以下限制仍然明确成立：

- BLOCK 需要可用的 BPF-LSM 前置操作 hook；只有 tracepoint 的模式不能声称操作已被阻止；
- 带 argv 条件的 exec 规则支持 exec 后 KILL 或 NOTIFY，不支持 exec 前 BLOCK；
- V1 不可变 snapshot 只接受文档声明的 exact/prefix 文件 matcher；suffix/contains 仍被拒绝，高级 file-flow hook 是独立的显式启用配置；
- policy delta 不能引入引擎加载时未预留的 hook 或 matcher 类别；
- Agent 或 MCP session 身份本身不是内核隔离边界，进程必须绑定到预期 ActPlane 运行时域；
- snapshot 替换和单规则 patch 需要各自明确的可信权限，不能作为 Agent 自授权机制。

逐操作合同见 [`support-matrix.md`](support-matrix.md) 和 [`security_model.md`](security_model.md)。

## 验收证据

本修订已在本地完成以下验收：

- `cargo fmt --all -- --check`；
- `cargo test --workspace --locked`；
- `make -C bpf test`，39/39 个谓词测试通过；
- normal 与 legacy BPF 源码重建结果和仓库内预构建对象逐字节一致；
- 顶层 `make build` 路径的 release 构建通过；
- E1–E12 live enforcement 12/12 通过；
- 特权 BPF-LSM smoke test 证明 write 和 unlink 在文件系统副作用前被 BLOCK；
- 迁移后的长会话实验六组干预计数均与预期一致：`0/1/5/20/0/5`。

VM 长会话驱动器已迁移到 Rust 产品路径，并通过 shell 语法与依赖路径检查。动态 VM 运行仍需要具备 QEMU、cpio、busybox 和合适 guest kernel 的宿主；本地验收环境没有把它记录为已运行。
