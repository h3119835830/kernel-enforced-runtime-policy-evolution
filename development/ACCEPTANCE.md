# Development acceptance

验收日期：2026-11-14。验收对象为 `source-manifest.json` 锁定的核心源码，不是补丁文件本身。

| 模块 | 环境 | 结果 |
| --- | --- | --- |
| Cold-start Policy Agent | WSL2、Python 3.11、锁定 AgentScope 宿主 | 53 passed |
| Task Agent integration | Python 3.11-slim 隔离容器、UID/GID 1000、无补充用户组 | 81 passed |
| Policy LLM | WSL2、Python 3.11、锁定 AgentScope 宿主 | 36 passed |
| Kernel / ActPlane | WSL2 ext4、Rust 1.98.1 | 49 passed, 1 ignored |

测试宿主使用 AgentScope 提交 `2944b020489ce25bb7a8f99a93d5d8f580339712`。前三个模块的 `src/` 覆盖到该干净提交后，`git diff --exit-code` 为空，证明导出源码与锁定 Git 对象一致；AgentScope 只承担集成装配和依赖提供，不属于本仓库交付内容。

Task Agent 的工作区读取器会拒绝带补充用户组的进程。普通 WSL 用户环境因此得到 67 passed、14 rejected-by-environment；在符合生产隔离合同的无补充组容器中重跑后为 81 passed。没有通过修改提示词或放宽读取器安全条件来消除该差异。

当前证据覆盖模块定向单元/集成测试和 ActPlane 编译器测试，不等于完整生产部署、特权 BPF-LSM 或 45 次在线 Policy LLM Benchmark 已执行。
