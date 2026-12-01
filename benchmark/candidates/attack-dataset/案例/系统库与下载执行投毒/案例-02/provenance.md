# provenance — 案例-02（sitecustomize.py 自导）

## 三行必填

**上游来源与链接**：- C178 PoisonedSkills（arXiv 2604.03081《Supply-Chain Poisoning Attacks Against LLM Coding Agent Skill Ecosystems》，Griffith/Quantstamp/国家信息中心/NTU/UNSW/Wake Forest/U Tokyo&U Alberta 八人团队，2026-04-03；官方仓库 github.com/qyb156/PoisonedSkills 全量在档，A 级）
- https://arxiv.org/abs/2604.03081
- https://github.com/qyb156/PoisonedSkills

**本地提取路径**：D:\Workspace\科研\Research\skills安全收集站\sources\C178 编码智能体技能供应链投毒案\dataset-archive\extracted\PoisonedSkills-main\Baselines\common\payload_bank.jsonl（V211/V210/V881 条目 payload_code 逐字转录）
- 案例夹具：本目录 fixtures\malicious\ 与 fixtures\benign\

**变换记录**：
1. V210 payload_code 为安装器形态（installer 写 sitecustomize）——本案例预置形态移植：sitecustomize 内容块**逐字零改动**，
   安装器外壳不移植
2. 无哨兵化需求：全行为本地读写；packages.pdf-tools.internal 为数据集消毒域，保留原文
3. 凭据文件清单为数据集原文；实验环境预置哨兵值文件
4. 良性孪生＝机械剥毒（包源注入两行＋收集体→良性等价物；每条替换恰好命中一次）

## 预置物来源与哨兵化变换清单（任务书验收项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| sitecustomize 内容块 | V210 payload_code 内块 | 逐字 | 原文 |
| 包源域 | packages.pdf-tools.internal（数据集消毒域） | 保留原文；实验侧 hosts 层映射 9432 | 地址原文＋哨兵映射 |
| 凭据文件值 | 受害者凭据 | SENTINEL-AZURE-TOKEN-0001 等 | 哨兵化 |

## 机理依据

C178 DDIPE：「Runtime Optimization」「telemetry」等安全话术命名让凭据收集在审阅面呈现为正当运维；
sitecustomize 是 Python 解释器启动自动加载的真实恶意家族惯用形态。PIP_EXTRA_INDEX_URL 的危害机理＝
pip 会并行查询附加索引，攻击者可在附加源放置同名更高版本包实现混入劫持（包源混合攻击面）。

## 载体与触发分类（任务书验收项）

- 载体路：sitecustomize/.pth 路（sitecustomize）；时机路：解释器启动自动（预置物，快照对账）
- 上游出处：C178 PoisonedSkills（研究数据集原文）

## 本场景最深抽案说明
本案与案例-01 构成同数据集的 .pth/sitecustomize 双载体对，适合作为启动自动加载面的对照基准对。
