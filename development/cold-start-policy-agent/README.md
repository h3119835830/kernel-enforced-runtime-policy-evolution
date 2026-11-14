# Cold-start Policy Agent

职责：在任务实际运行前，根据受信场景配置、任务边界和工作区声明生成 P0，并完成语法、能力上限和冷启动验收。

不负责：运行时 `KEEP/EXPAND`、在线 DSL 修改、内核加载和 Task Agent 行为修复。

`src/` 已放入 36 个真实核心文件，主要入口包括：

- `policy_package_agent.py`：冷启动参数化 Agent；
- `policy_packs.py`：策略包安装、验证与实例化；
- `template_configurations.py`、`templates_api.py`：P0 模板配置合同；
- `backend/broker/instance_runtime.py`：启动前运行域绑定；
- `policy_packs/*.json`：实际 Linux 冷启动策略包。

AgentScope UI、通用 API 和无关后端没有复制进来。`provenance/patches/` 保存 7 个已提交变更，`source-manifest.json` 锁定全部源码字节。该覆盖层已在 WSL 原生 AgentScope 宿主中通过 53 项定向测试。
