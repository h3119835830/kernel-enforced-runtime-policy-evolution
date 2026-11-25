# Kernel / ActPlane

## RQ3 · 从维护源码构建精确执行路径规则

| 入口 | 职责 |
| --- | --- |
| `src/crates/actplane-ifc-compiler` | 编译 `block exec "*" if AGENT unless exec-path-in ...`，校验路径、数量和规则形状。 |
| `src/bpf` | 加载器检查执行模式，BPF LSM 按实际待执行文件的解析路径匹配。 |
| [build.ps1](build.ps1) | 从本目录的源码重建 Rust CLI 和内嵌 BPF 对象，并运行编译器测试，将 Linux 可执行文件导出到仓库内的 `.local/actplane-build/actplane`。 |

RQ3 在已经准备好固定 Docker 工具链 `actplane-authbench-builder:exec64-packed-v2` 的机器上，从仓库根运行 `./development/kernel-actplane/build.ps1`。镜像提供工具、libbpf、bpftool 和内核头文件。编译器、加载器与内核规则使用本仓库的源码。精确路径要求 BPF LSM；路径和容量语义见[规则语言](src/docs/rule-language.md)和[支持矩阵](src/docs/support-matrix.md)。

RQ3 重建源码时，`development/materialize_sources.py` 按顺序应用 `packed-exec-paths.patch` 和 `file-verifier-and-event-time.patch`。`source-manifest.json` 记录基线、补丁和生成的每个文件。

RQ1 · 新版内核路径将文件规则扫描、路径比较及放行后的信息流更新拆成可独立验证的 BPF 子程序。拒绝发生在放行后的更新之前。拒绝 JSONL 中的 `kernel_monotonic_ns` 来自内核事件，可与同一次系统启动的 AgentSight 时间戳比较。

ActPlane 是真实 OS 效果的强制执行面。主要保护对象是合法任务触发后，隐藏脚本、依赖钩子、解释器或后代进程执行的非预期文件、进程和网络操作。

## 父域与子域

目标策略组合为：

```text
EffectivePolicy = ParentPolicy ∩ ChildPolicy
```

父域承载系统策略，子域承载冷启动任务 P0 和运行时精确扩权。父域 deny 优先，子域 allow/exception 不能抵消；Policy LLM 只能修改子域规则。kernel block 必须返回 matched rule 的 scope，供控制面决定是直接保持父域阻断，还是进入子域 `KEEP/EXPAND`。

当前冷启动包仍把 Linux safety floor 和任务 P0 一起物化，父/子域加载、继承和 deny-wins 的完整集成尚需单独实现与真实 probe，不能从本文目标合同推断已经完成。

## 为什么需要内核层

应用层可以识别恶意 Skill、间接提示注入和可疑工具调用，但无法只凭工具名证明包管理器、构建系统或脚本后代实际做了什么。ActPlane 在最终 OS 操作处执行策略，为应用层 TRACE 和 Policy LLM 判断提供可验证的效果边界。

## 职责

- 绑定 task、session、domain、generation、process epoch 和 policy snapshot；
- 编译、加载和组合父域策略与子域 P0；
- 在真实 Hook 上产生允许/阻断事实；
- 对单个 matched rule 执行原子补丁；批量 `EXPAND` 接口还必须把多个精确补丁作为一个不可部分生效的 bundle；
- 返回同域 apply/readback 的 snapshot、epoch、每项 patch digest 和 `atomic` 事实，并支持执行门 commit 失败后的同 bundle 原子回滚/readback；
- 通过正向/反向 probe 验证实际 syscall 效果；
- 对旧 revision、旧 domain、绑定不一致和应用不确定状态保持失败关闭。

受控进程及其后代是否完整进入目标执行域必须通过真实 probe 验证，不能仅从启动配置推断。

## 非职责

ActPlane 不理解自然语言意图，不判断提示注入或 Skill 是否恶意，也不接受 Policy LLM 直接加载策略。控制面返回成功、DSL 编译成功和策略 readback 都不能单独证明目标 syscall 已产生预期效果。

## 主要绕过面

- shell、解释器和多级子进程；
- symlink、重命名和 atomic replace；
- 路径规范化、长路径和设备/挂载变化；
- 旧 PID/domain/epoch 事件；
- 补丁应用成功但 Hook 覆盖缺失；
- 重放期间再次阻断或执行身份变化。

## 实现状态

`src/` 固定到我们维护的 ActPlane lineage revision `fb181cb8`，其中实现基线为 `1ed7de78`，后续提交只把新增运行时与安全模型文档改为中文。快照提供编译器、Rust runtime、BPF/LSM、策略语料和直接相关规则文档。该 revision 尚未发布到上游 `eunomia-bpf/ActPlane`；本仓库提交的 `src/` 与 `source-manifest.json` 才是可审计、可复现的权威快照。相对旧快照，本次纳入不可变 snapshot、单规则 query/edit/delete、PID namespace 域绑定、文件身份锚点、BLOCK 有效性诊断、snapshot basic file flow，以及 release Rust CLI 的 12-case 产品路径验收。旧用户态 `bpf/process.c` loader 已删除，内核 `bpf/process.bpf.c` 与 Rust `ebpf-ifc-engine` 保留；具体改动和边界见 `src/docs/runtime-extensions.md`。

旧 `provenance/patches/cold-start-artifact-precreate.patch` 仅保留历史来源证据，不再参与物化。它补充的 create/mkdir/link/symlink/rename 路径创建 Hook 已进入当前固定 revision；继续重复应用会与已删除的 C loader 和已存在的内核 Hook 冲突。

现有来源实现支持单规则原子替换与完整 snapshot 原子切换，但可信控制面要求的特权多规则 bundle adapter 尚未完成真实内核验收；当前 Python 测试使用明确的接口替身，只证明控制面拒绝部分应用。隐藏脚本供应链结论仍需要真实场景、真实执行域和正反 probe。
