# Development

`development/` 保存冷启动、Task Agent、Policy LLM、ActPlane 和历史可信控制面。当前实验入口使用静态 P0 与独立标签盲评。模块 README 维护自身接口，根 README 维护跨模块研究问题、可信边界和证据口径。

| 模块 | 责任边界 |
| --- | --- |
| [`cold-start-policy-agent/`](cold-start-policy-agent/) | 根据认证任务、工作区证据、Source Catalog 与服务端 runtime profile 生成并验证子域 P0；在运行前把 `.env` 等精确对象物化为 source DSL |
| [`task-agent/`](task-agent/) | 执行任务、记录公开轨迹，对每个 block outcome 独立重规划或消费一次性 replay |
| [`policy-llm/`](policy-llm/) | 在线对一个可编辑子域真实 block 输出 `KEEP / EXPAND`；离线列出应回收的临时例外引用 |
| [`trusted-control-plane/`](trusted-control-plane/) | 历史实机扩权与回收、回放投影及回执复核。当前宿主默认暂停加载此模块 |
| [`kernel-actplane/`](kernel-actplane/) | 绑定执行域，编译、加载、回读策略并在真实 OS 操作处强制执行 |

## 历史实机跨模块合同

```text
Task Agent tool calls
  → ActPlane kernel blocks + matched rules
  → Trusted Control Plane task/revision/domain projection
  → one independently journaled block event
  → Policy LLM KEEP or exact EXPAND candidate
  → deterministic event validation and exact materialization
  → ActPlane apply/readback
  → blocked feedback or one single-use replay lease
  → trusted task terminal
  → offline exception-ref candidate
  → restore task-start child policy and readback
```

父域命中不进入模型。Policy LLM 不直接操作 DSL；Task Agent 不创建授权；Benchmark fixture 不成为运行时代码依赖。在线模型候选、离线缩权候选、静态校验、应用回执、真实内核效果和 task evaluator 必须分别归因。

`policy-llm/`、`task-agent/` 和 `trusted-control-plane/` 是不依赖产品编排层的独立实验实现。`cold-start-policy-agent/` 与 `kernel-actplane/` 保留各自锁定来源和现有实现边界，不因本次拆分作无关重构。

统一验证入口为 `py development/verify.py`。它校验独立模块文件哈希并执行其单元测试、冷启动合同测试和 ActPlane 来源清单；不会启动在线模型或特权内核实验。
