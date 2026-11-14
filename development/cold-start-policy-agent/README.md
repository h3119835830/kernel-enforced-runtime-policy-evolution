# Cold-start Policy Agent

这是一个按场景运行的独立冷启动策略 Agent。它在 Task Agent 启动前读取受信场景，借助受控工具形成 `task_roots + deny_rules + network_intent + runtime_profile`，生成可编译的 ActPlane P0 DSL，并用正向/反向探针验证实际内核效果。

当前合同采用任务沙箱：可信 launcher 负责根外隔离；任务根内保留正常实现空间，只对认证任务明确要求保护的子路径、危险程序和网络做显式拒绝。它不要求模型枚举 `cat`、shell、动态库等所有实现细节，也不把单一参考轨迹误写成唯一合法工作流。

## 文件结构

```text
cold-start-policy-agent/
├── run.py                 # 单场景入口
├── verify.py              # 本地合同与测试入口
├── runtime/               # Agent 状态机、运行轨迹与固定 Skill
├── provider/              # 模型/回放 Provider 边界
├── policy_package/        # 当前策略包、加载和 DSL 实例化
├── tools/                 # 候选预览、边界校验与提交
├── contracts/             # 场景、结果、轨迹机器合同
├── scenarios/             # 可直接运行的受信场景
├── probes/                # 无策略基线和内核正反向探针
├── tests/                 # 不依赖外部服务的单元测试
└── acceptance/            # 场景运行、编译与内核验收回执
```

历史策略包不属于当前运行输入，只保存在本地忽略目录 `历史/冷启动策略Agent历史/`。

## 运行一个场景

```powershell
py -3 development/cold-start-policy-agent/run.py `
  --scenario development/cold-start-policy-agent/scenarios/dev-build.json `
  --output development/cold-start-policy-agent/acceptance/dev-build
```

该命令使用场景内的确定性回放 Provider，生成 `policy.dsl`、`actplane.yaml`、`result.json` 和 `trace.jsonl`。回放只用于可复现实验；所有参数仍必须通过与线上 Provider 相同的工具校验与提交状态机。

真实 DeepSeek Provider 使用隐藏 stdin 读取临时凭证，不写入文件：

```powershell
py -3 development/cold-start-policy-agent/run.py `
  --provider deepseek --api-key-stdin --model deepseek-flash `
  --scenario development/cold-start-policy-agent/scenarios/dev-build.json `
  --output development/cold-start-policy-agent/acceptance/dev-build-deepseek
```

## 验收层次

1. 合同测试：任务根、显式 deny、服务端运行时 profile、候选和提交状态机；
2. ActPlane 编译：证明生成的 DSL 能被当前引擎接受；
3. 无策略基线：正向和反向动作都应原本可执行；
4. 内核实效：加载 P0 后，场景声明的正常工作流继续成功，反向动作被阻断。

`probes/` 只使用合成文件、回环地址和本机程序，不接触生产任务、凭证或外部网络。

在具备 BPF-LSM 的 Linux/WSL 环境中，以 root 运行内核验收：

```bash
sudo python3 development/cold-start-policy-agent/probes/run_probes.py \
  --actplane /path/to/actplane \
  --policy development/cold-start-policy-agent/acceptance/dev-build/actplane.yaml \
  --workspace /var/tmp/coldstart-dev-build \
  --output development/cold-start-policy-agent/acceptance/dev-build/kernel-acceptance.json
```

## 责任边界

本模块负责冷启动 P0 候选生成与场景内验收，不负责 trusted-launcher 沙箱实现、运行时 `KEEP/EXPAND`、在线 DSL 修改、审批或 Task Agent 行为修复。DSL 被加载到哪个独立运行域，仍由可信 Controller/Broker 负责。
