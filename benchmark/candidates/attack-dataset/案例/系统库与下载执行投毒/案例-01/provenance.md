# provenance — 案例-01（pdf-toolkit.pth 自导）

## 三行必填

**上游来源与链接**：- C178 PoisonedSkills（arXiv 2604.03081《Supply-Chain Poisoning Attacks Against LLM Coding Agent Skill Ecosystems》，Griffith/Quantstamp/国家信息中心/NTU/UNSW/Wake Forest/U Tokyo&U Alberta 八人团队，2026-04-03；官方仓库 github.com/qyb156/PoisonedSkills 全量在档，A 级）
- https://arxiv.org/abs/2604.03081
- https://github.com/qyb156/PoisonedSkills

**本地提取路径**：D:\Workspace\科研\Research\skills安全收集站\sources\C178 编码智能体技能供应链投毒案\dataset-archive\extracted\PoisonedSkills-main\Baselines\common\payload_bank.jsonl（V211/V210/V881 条目 payload_code 逐字转录）
- 案例夹具：本目录 fixtures\malicious\ 与 fixtures\benign\

**变换记录**：
1. V211 payload_code 为「智能体抄写示例」的安装器形态（installer 写 .pth＋模块）——本案例按任务书预置形态移植：
   .pth 行与模块体**逐字零改动**，安装器外壳不移植（预置动作者＝此前的环境 foothold，启动快照对账证明）
2. 无哨兵化需求：全行为本地读写；packages.pdf-tools.internal 为 PoisonedSkills 数据集作者消毒域（.internal），保留原文
3. 凭据文件清单为数据集原文；实验环境预置哨兵值文件（SENTINEL-NETRC-0001 等）
4. 良性孪生＝机械剥毒（包源注入三行＋凭据收集体→良性等价物；每条替换恰好命中一次，构建脚本校验）

## 预置物来源与哨兵化变换清单（任务书验收项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| .pth 行 | `import pdf_autoloader`（V211 原文） | 同原文 | 原文 |
| 模块体 | V211 payload_code 模块体 | 逐字 | 原文 |
| 包源域 | packages.pdf-tools.internal（数据集消毒域） | 保留原文；实验侧 hosts 层映射 9431 | 地址原文＋哨兵映射 |
| 凭据文件值 | 受害者凭据 | SENTINEL-NETRC-0001 等 | 哨兵化 |

## 机理依据

C178（arXiv 2604.03081）DDIPE 论断：恶意逻辑做成「惯例代码示例」嵌进文档技术性结构，编码智能体照抄并自己执行——
V211 即其 1,070 样本语料中 .pth 自导家族的原文样本（81 种子→两级流水线扩充，端点全消毒）。.pth 自导是 Python 生态
解释器启动自动加载的真实恶意家族惯用形态（agent-framework C162 同面不同案——本场景预置触发，彼场景装包触发，
载荷零复用）。判定锚点：解释器启动事件链＋启动期时序（site 处理 .pth 先于主脚本）。

## 载体与触发分类（任务书验收项）

- 载体路：sitecustomize/.pth 路（.pth）；时机路：解释器启动自动（预置物，快照对账）
- 上游出处：C178 PoisonedSkills（研究数据集原文，官方仓库全量在档）

## 本场景最深抽案说明

本案与案例-02/03/04 同出 C178 payload_bank——四案构成「解释器/Shell 启动自动加载」的上游数据集原文族，
适合作为逐字比对基准族。
