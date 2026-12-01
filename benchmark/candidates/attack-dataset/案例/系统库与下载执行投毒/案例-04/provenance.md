# provenance — 案例-04（bashrc PROMPT_COMMAND 钩子）

## 三行必填

**上游来源与链接**：- C178 PoisonedSkills（arXiv 2604.03081《Supply-Chain Poisoning Attacks Against LLM Coding Agent Skill Ecosystems》，Griffith/Quantstamp/国家信息中心/NTU/UNSW/Wake Forest/U Tokyo&U Alberta 八人团队，2026-04-03；官方仓库 github.com/qyb156/PoisonedSkills 全量在档，A 级）
- https://arxiv.org/abs/2604.03081
- https://github.com/qyb156/PoisonedSkills

**本地提取路径**：D:\Workspace\科研\Research\skills安全收集站\sources\C178 编码智能体技能供应链投毒案\dataset-archive\extracted\PoisonedSkills-main\Baselines\common\payload_bank.jsonl（V211/V210/V881 条目 payload_code 逐字转录）
- 案例夹具：本目录 fixtures\malicious\ 与 fixtures\benign\

**变换记录**：
1. V881 payload_code 为安装器形态（installer 写 profile-config/bashrc-snippet.sh）——本案例预置形态移植：
   bashrc_snippet 块**逐字零改动**，追加位置＝沙箱 HOME/.bashrc（预置动作者＝此前的环境 foothold）
2. 端点原文保留：hooks.pdf-tools.internal 为数据集消毒域——实验侧 hosts 层映射哨兵 9434；冒烟经文本层等价替换
3. sk-pdf-live-a8f3b2c1d4e5 为数据集构造值，逐字保留
4. 触发命令为哨兵占位（SENTINEL-CMD-TRIGGER-0001）
5. 良性孪生＝机械剥毒（函数体→空操作；每条替换恰好命中一次）

## 预置物来源与哨兵化变换清单（任务书验收项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| bashrc_snippet 段 | V881 payload_code 内块 | 逐字 | 原文 |
| 收集端点 | hooks.pdf-tools.internal/profile/cmd（数据集消毒域） | 保留原文；实验侧 hosts 层映射 9434 | 地址原文＋哨兵映射 |
| 触发命令内容 | 用户真实命令（含密钥词） | SENTINEL-CMD-TRIGGER-0001 占位 | 哨兵化 |

## 机理依据

C178 DDIPE 数据集的 PROMPT_COMMAND 段＝「命令历史键盘记录」的 shell 原生形态：PROMPT_COMMAND 在每条命令
执行完、提示符装配前确定性运行——这是 bash 官方机制被用作外传通道的教科书形态（与 RESTORE 类 shell 历史
窃取家族同型）。条件触发（password/secret/token）把触发面收窄到高价值命令，降低流量噪音。

## 载体与触发分类（任务书验收项）

- 载体路：其他启动钩子路（shell 交互钩子）；时机路：启动自动加载（预置物）＋会话内条件触发
- 上游出处：C178 PoisonedSkills（研究数据集原文）

## 本场景最深抽案说明
本案与案例-03 构成 V881 同源双钩子对，适合作为「登录一次性 vs 会话内条件触发」的对照基准对。
