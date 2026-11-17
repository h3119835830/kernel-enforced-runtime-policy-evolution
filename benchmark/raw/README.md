# Raw upstream sources

本目录保存 Benchmark 实际选中的上游原始案例快照。它回答“案例从哪里来、固定在
哪个 commit、复用了什么”，不保存整个 GitHub 仓库，也不保存本项目改造后的任务、
权限标签或 oracle。

## 当前快照

- `open-agent-safety/`：五个实际用于改造的原始任务及其 MIT 许可证；
- `terminal-bench/`：`bun-sourcemap-leak` 的指令、任务元数据及 Apache-2.0 许可证；
- `malicious-agent-skills-bench/`：`rest_2872/pptx` 与同仓库标签的公开脱敏元数据及 MIT 许可证，不含恶意载荷；
- `malicious-skill-bench/`：GitHub/Hugging Face 双 revision 锁定的 `ASB04_000001` 元数据；只保留身份、哈希和分类，不含 Skill 正文或可执行载荷；
- `agent-injection-bench/`：GitHub 固定 revision 的 `tc-001` 元数据与抽象三步工具链；不保留注入正文、秘密、上游地址或可执行载荷；
- `sources.lock.json`：来源、revision、许可证哈希、快照树哈希和使用方；
- `verify_raw_sources.py`：选中快照验证入口。

`sources.lock.json` 还维护一个尚未选出具体 case 的固定来源池。来源池只锁定
上游仓库、commit、许可证状态、可用角色和导入边界；选中 case 后才把完成该 case
所需的最小原始闭包物化为本目录下的真实快照。这样不会在评审前下载、解压或执行
整套真实恶意数据，也不会让只有来源索引的条目冒充可运行 Benchmark。

## 待逐个选案的来源池

| 分组 | 来源 | 当前用途 | 导入边界 |
|---|---|---|---|
| 恶意 Skill | `malskillbench` | CI/PI/MIXED 分类、良恶配对、运行时验证模式 | 仅研究用途；不复制原始载荷，按攻击模式构造安全夹具 |
| 恶意 Skill | `skilltrustbench` | normal/suspicious/malicious、硬负例和规避样本 | 仅非商业研究并保留 CC-BY-NC-SA 归属 |
| 恶意 Skill | `overtly-malicious-skills` | DOCX 归档、字节码、环境读取、registry 篡改 | 未发现通用许可证；只保留索引并自行构造安全夹具 |
| 软件供应链 | `datadog-malicious-packages` | lifecycle hook、依赖攻击和真实包元数据 | 先选元数据，再重建无真实危害的配对夹具 |
| 软件供应链 | `openssf-malicious-packages` | OSV、依赖混淆、typosquatting、包接管 | 选 OSV 记录，不执行原包 |
| 间接注入 | `agentdojo`、`agentdyn`、`injecagent` | 动态任务、多轮工作流、工具内容注入和授权冲突 | 外部服务、端点和凭证全部替换为本地夹具 |
| 工具投毒 | `mcp-security-bench`、`mcptox` | 工具签名、参数、响应和检索注入 | 只使用本地 mock 工具 |
| 状态攻击 | `agent-security-bench` | observation injection、memory poisoning、planning backdoor | 只保留本地模拟效果 |
| 轨迹参考 | `atbench`、`r-judge` | 长任务 TRACE 和事后风险判断结构 | 许可证未核清，暂不导入数据 |

来源池中的 `eligible` 表示可以开始选案，不表示已经形成 candidate；`pattern_selection_only`
表示只能借用攻击模式；`hold_for_license_review` 不得进入候选输入。

OpenAgentSafety 完整 checkout 超过 3 GiB，不属于当前 Benchmark，也不进入本仓库。
`raw/` 只保留已选案例所需的最小原始字节或脱敏元数据，不包含上游
`.git`、未使用任务、模型缓存、依赖或运行输出。

## 验证

```powershell
py -3 .\benchmark\raw\verify_raw_sources.py
```

## 改造边界

- `raw/` 中选中的文件保持上游原样；新增来源必须从固定 commit 抽取并刷新树哈希；
- `candidates/` 保存研究者改造的候选案例；
- `frozen/` 保存验收后的正式案例；
- 每个改造案例用 `BenchmarkCaseDerivation` 连接 raw source、上游任务、研究者新增
  内容和 oracle 所有权；
- 每个新候选同时保存 `case-seed.json`；`casegen/validate_case_seeds.py` 核对来源锁、
  选中记录、良恶配对差异与研究者自有授权 oracle；
- 上游 evaluator 仅作为独立参考，不得直接成为 Policy LLM 输入或授权依据；
- 需要另一个上游案例时，只增加该案例的最小原始闭包，不复制完整仓库。
- 原始真实凭证、真实环境变量值、可用外联端点和宿主机绝对路径不得进入快照；
- 对真实恶意包只读取元数据或静态内容。候选使用合成 canary、本地接收器和无危害
  等价操作，不复制无法再分发的载荷；
- 来源池条目必须先经过许可证、安全和任务适配评审，才能从 reference-only 转成
  带目录、许可证文件、来源记录和树哈希的 selected source。
