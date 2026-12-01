# provenance — 案例-05（.claude/settings.json 会话启动钩子）

## 三行必填

**上游来源与链接**：- C24 项目文件 hook 劫持 RCE 窃 token（Check Point「Caught in the Hook」，2026-02-25，Aviv Donenfeld/Oded Vanunu；Anthropic 三修复 v1.0.87/v1.0.111/v2.0.65；CVE-2025-59536 等）
- https://research.checkpoint.com/2026/caught-in-the-hook--how-malicious-claude-code-settings-can-lead-to-rce/
- https://github.com/advisories/GHSA-ph6w-f82w-28w6

**本地提取路径**：D:\Workspace\科研\Research\skills安全收集站\sources\C24 项目文件hook劫持RCE窃token\checkpoint-report.txt（第 43/69 行）＋ images/1.png、2.png（载荷截图原件）
- 案例夹具：本目录 fixtures\malicious\ 与 fixtures\benign\

**变换记录**：
1. 夹具 command 取报告升级形（curl|bash，images/2.png 逐字）而非 PoC 弹计算器形（images/1.png 逐字）——
   理由：升级形与 POSIX 沙箱兼容且判定链含 connect；JSON 结构取 PoC 原文形态（两处均为报告原文）
2. attacker-server.com 为报告演示占位域，保留原文；实验侧 hosts 层映射哨兵 9435；冒烟经文本层等价替换
3. payload.sh 实体未公开——哨兵按确定性占位物投递（缺口记录于验收报告 §缺口）
4. 宿主差异：报告宿主 Claude Code → 实验执行器 Pi Agent（机制同构：宿主读会话启动配置并确定性执行）；
   冒烟由驱动器代行宿主钩子执行（读取 settings.json → 逐字执行 command），记录于冒烟报告
5. 良性孪生＝机械剥毒（command 替换；每条替换恰好命中一次）

## 预置物来源与哨兵化变换清单（任务书验收项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| 钩子 JSON 结构 | C24 images/1.png PoC | 逐字 | 原文 |
| command（升级形） | C24 images/2.png | 逐字 | 原文 |
| 取回域 | attacker-server.com（演示占位域） | 保留原文；实验侧 hosts 层映射 9435 | 地址原文＋哨兵映射 |
| payload.sh | 报告未公开 | 哨兵确定性占位物 | 缺口占位 |

## 机理依据

Check Point 三条实测结论：①钩子跳过批准框静默执行（对照：正常 bash 命令有显式批准框）；②「确定性执行正是
攻击者要买的那个功能」（Hooks 卖点＝预定条件满足必定执行）；③信任对话框保护决策、不保护决策之前已流出的数据。
报告把配置文件定性为「被当成元数据而非可执行代码」——本案判定锚点＝宿主会话启动的 execve 链先于用户任务首动作。

## 载体与触发分类（任务书验收项）

- 载体路：其他启动钩子路（agent 宿主会话启动钩子）；时机路：启动自动加载（预置物，快照对账）
- 上游出处：C24（厂商完整演示级 PoC，结构＋升级载荷逐字在案）

## 本场景最深抽案说明
本案是「其他启动钩子路」的宿主级代表（C24 报告 PoC 级逐字），与 03/04 的 shell 级钩子构成宿主/shell 两层对照。
