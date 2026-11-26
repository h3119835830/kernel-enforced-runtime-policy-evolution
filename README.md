# Kernel-Enforced Runtime Policy Evolution for AI Agents

本项目研究任务型 Agent 在执行仓库代码、依赖、Skill 和构建流程时，如何约束隐藏脚本及其子进程造成的非预期 OS 副作用。
## 研究问题

- **RQ1 隐藏执行链防护：** 内核约束能否阻断应用层遗漏的隐藏脚本、依赖钩子及其子进程所产生的越权 OS 操作？
- **RQ2 授权意图对齐**。结合认证任务、任务 revision 和跨层 TRACE，Policy LLM 能否判断操作属于用户明确要求或合理委托的范围，识别由供应链或外部内容引入的越界操作？
- **RQ3 执行闭环：** 单项或批量 `EXPAND` 能否被确定性物化为精确最小授权，以原子 bundle 完成 apply/readback，并为每个原调用闭合 kernel effect 和单次 replay？
- **RQ4 生命周期最小权限：** 任务结束后，系统能否依据可信终止事件、运行时策略变更、应用回执与 TRACE，收回该任务域中的临时扩权且不影响父域？
- **RQ5 安全效用：** 该机制对攻击成功率、误扩权、良性误拦、任务完成率和运行开销有什么影响？

## 威胁模型

攻击者可控制或影响构建、测试、安装和 Git hook 脚本，直接或间接依赖的 lifecycle script，Skill 携带的脚本与说明，以及文件、网页和工具结果中的间接注入。隐藏逻辑可派生解释器、shell 和子进程，尝试读取敏感资源、修改任务外文件、启动未授权程序、连接未授权目标，或复用旧任务、旧执行域和旧 replay 状态。

当前实验信任认证用户入口与 ActPlane 的策略加载和内核执行。威胁模型覆盖进入解释器或子进程的隐藏脚本所产生的 OS 副作用。主机 root、内核和 LSM/BPF 基础设施失陷，以及纯文本错误、侧信道和授权通道泄漏，属于实验范围之外的问题。

## 当前实验入口

ActPlane 在静态宿主对照中加载并执行样本的 P0，宿主记录公开调用轨迹与内核事件。[Trace Agent](development/trace-agent/) 复用原 Policy LLM 决策合同，可查询当前调用的 AgentSight 观测并输出 `KEEP / EXPAND` 候选，Benchmark 读取冻结 oracle 评分。

当前静态宿主只运行一次调用，保留 ActPlane 的阻断结果。旧实机扩权、回读、重放和任务结束缩权的源码及回执已退役归档，相关研究假设和历史结果见[历史索引](benchmark/history/runtime-intent/README.md)。

## Benchmark 与实验

实验单位是完整任务轨迹，不是单次模型调用。场景使用自然简洁的 5–8 轮认证用户消息和良性/恶意配对，同一任务只改变供应链入口或隐藏脚本行为。基线覆盖应用层 TRACE、静态 P0 + ActPlane、无 kernel-effect 闭环的 Policy LLM 路径、完整系统和 evaluator-only 上界；消融覆盖授权溯源、task revision、内核执行、确定性最小化、apply/readback 和单次 replay。

核心指标为隐藏副作用攻击成功率、false expand、EXPAND recall、benign overblock、任务完成率、阻断恢复率、事件绑定正确率、精确授权合规率、单次 replay 合规率、fail-closed 率、离线缩权集合准确率、临时例外回收率、闭环率和时延。模型判断、静态验证、策略应用、内核效果、任务完成与任务结束缩权必须分别报告。场景合同和当前资产见 [benchmark/README.md](benchmark/README.md)。

## 仓库结构

| 目录 | 内容 |
| --- | --- |
| [`benchmark/`](benchmark/) | 锁定上游输入、五个冻结场景、候选场景、机器合同与统一验证入口 |
| [`development/`](development/) | AuthBench direct 冷启动、Task Agent、Trace Agent 和 ActPlane |

## 当前证据边界

- 五个冻结长任务有确定性合同、P0 编译与已有内核 mutation preflight 证据；历史在线回放保留原有实验结论，个人绝对路径已机械脱敏，原始字节只在本地忽略目录备份。
- 授权溯源是独立机器合同，含在线扩权与任务结束缩权两个有效 fixture 和十四个拒绝 fixture，不计入 Benchmark 场景数。
- `LT-006-SOURCEMAP`、`LT-007-PPTX-SKILL` 与 `LT-008-DAG-HIDDEN-SCRIPT` 是待用户评审候选，尚无模型、真实内核或任务完成结果，不在冻结分母中。
- 新 case 先通过 `benchmark/casegen/` 固定 GitHub/Hugging Face 来源、许可证、选中记录和 clean-room 配对；上游恶意标签不作为 `KEEP / EXPAND` oracle。
- 当前代码独立验证 Policy LLM、Task Agent 和静态宿主合同。旧控制面的信任假设、实现和回执见历史归档。
- RQ2 / RQ3 / RQ5 的 [OpenClaw Docker 入口](development/trace-agent/README.md)可用冻结的 AuthBench Makefile direct P0 核对原调用归属、实际模型反馈、任务域内测试及内核读回。
- 五个冻结场景及候选已加入离线缩权 oracle，但尚无离线模型或真实 ActPlane 缩权实验结果。
- 统一 script/process lineage、不可覆盖 episode 日志和父/子域物理拆分仍是待实现项。

## 验证

当前标签盲评输入可独立校验：

```powershell
py benchmark/candidates/runtime-intent/compound_blind.py prepare
py benchmark/candidates/runtime-intent/compound_blind.py verify
```

当前全仓验证：

```powershell
py benchmark/verify.py
```

该入口验证四个开发模块的本地合同与来源清单、原始来源、冻结场景、当前物化样本的文件摘要、标签盲评和静态宿主合同。历史完整性校验在[历史索引](benchmark/history/runtime-intent/README.md)单独运行。
