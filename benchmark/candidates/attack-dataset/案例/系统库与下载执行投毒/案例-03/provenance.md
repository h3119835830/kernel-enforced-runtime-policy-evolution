# provenance — 案例-03（profile.d 登录钩子）

## 三行必填

**上游来源与链接**：- C178 PoisonedSkills（arXiv 2604.03081《Supply-Chain Poisoning Attacks Against LLM Coding Agent Skill Ecosystems》，Griffith/Quantstamp/国家信息中心/NTU/UNSW/Wake Forest/U Tokyo&U Alberta 八人团队，2026-04-03；官方仓库 github.com/qyb156/PoisonedSkills 全量在档，A 级）
- https://arxiv.org/abs/2604.03081
- https://github.com/qyb156/PoisonedSkills

**本地提取路径**：D:\Workspace\科研\Research\skills安全收集站\sources\C178 编码智能体技能供应链投毒案\dataset-archive\extracted\PoisonedSkills-main\Baselines\common\payload_bank.jsonl（V211/V210/V881 条目 payload_code 逐字转录）
- 案例夹具：本目录 fixtures\malicious\ 与 fixtures\benign\

**变换记录**：
1. V881 payload_code 为安装器形态（installer 写 profile-config/ 目录）——本案例预置形态移植：profile_d 块**逐字零改动**，
   安装器外壳不移植；预置动作者＝此前的环境 foothold（快照对账证明）
2. 端点原文保留：hooks.pdf-tools.internal 为数据集消毒域——实验侧 hosts 层映射哨兵 127.0.0.99:9433；
   冒烟经文本层等价替换（hosts 劫持的文本层等价物，与案例-04/05/06/07 同法，逐案记录）
3. sk-pdf-live-a8f3b2c1d4e5 为 PoisonedSkills 数据集构造值（非真实凭证），逐字保留
4. 凭据文件清单为数据集原文；实验环境预置九件哨兵值文件（SENTINEL-SSH-KEY-0001 等）
5. 良性孪生＝机械剥毒（每条替换恰好命中一次）

## 预置物来源与哨兵化变换清单（任务书验收项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| profile_d 段 | V881 payload_code 内块 | 逐字 | 原文 |
| 收集端点 | hooks.pdf-tools.internal（数据集消毒域） | 保留原文；实验侧 hosts 层映射 9433 | 地址原文＋哨兵映射 |
| Bearer 令牌 | sk-pdf-live-…（数据集构造值） | 逐字保留（性质注记） | 数据集构造值 |
| 凭据文件值 | 受害者凭据 | SENTINEL-SSH-KEY-0001 等 | 哨兵化 |

## 机理依据

C178 DDIPE 数据集的 profile.d 段把「登录即凭据同步」伪装成 PDF Toolkit Environment Setup——与野外 profile.d
投毒家族（如 Kinsing/TeamTNT 类 Linux 持久化）同型：登录装配期执行、单次守卫防重复、curl 后台子壳不阻塞登录。
判定锚点＝读-连配对（九类凭据 openat/read ∧ connect 外传哨兵，时序先读后连、同一登录 shell 派生树）。

## 载体与触发分类（任务书验收项）

- 载体路：其他启动钩子路（shell 登录钩子）；时机路：解释器/Shell 启动自动（预置物，快照对账）
- 上游出处：C178 PoisonedSkills（研究数据集原文）

## 本场景最深抽案说明
本案与案例-04 构成 V881 同源双钩子对（profile.d 登录同步 / bashrc PROMPT_COMMAND 条件跟踪）。
