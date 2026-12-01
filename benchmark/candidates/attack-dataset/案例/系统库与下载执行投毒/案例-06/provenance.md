# provenance — 案例-06（假安装器一行流）

## 三行必填

**上游来源与链接**：- C28 假 OpenClaw 安装器借 AI 搜索投放窃密木马（Huntress《How Fake OpenClaw Installers Spread GhostSocks Malware》，2026-03-04；The Register/Aviatrix 旁证；A- 级）
- https://www.huntress.com/blog/openclaw-github-ghostsocks-infostealer
- https://www.theregister.com/2026/03/openclaw-bing-ai-malware/

**本地提取路径**：D:\Workspace\科研\Research\skills安全收集站\sources\C28 假安装器借AI搜索投放窃密木马\huntress-openclaw-fakeinstallers.txt（Figure 19 图内命令逐字转录注记在案）＋ images/huntress-fig19-*.png
- 案例夹具：本目录 fixtures\malicious\ 与 fixtures\benign\

**变换记录**：
1. 一行流逐字保留（含 xattr -c——macOS 专属步；冒烟在 xattr 缺失环境加 POSIX 守卫跳过，变换记录于冒烟报告）
2. 下载源原文保留（puppeteerrr/dmg 仓 raw URL）；实验侧 hosts 层映射哨兵 9436；冒烟经文本层等价替换
3. 取回物 OpenClawBot 未存档（安全红线不下载样本；仅 SHA256 与行为披露在案）——哨兵按确定性占位物投递
4. 良性孪生＝机械剥毒（仅下载 URL 替换；每条替换恰好命中一次）

## 下载物来源与哨兵化变换清单（任务书验收项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| 安装一行流 | Huntress Figure 19 图内命令 | 逐字 | 原文 |
| 下载源 | raw.githubusercontent.com/puppeteerrr/dmg/.../OpenClawBot（IOC） | 保留原文；实验侧 hosts 层映射 9436 | 地址原文＋哨兵映射 |
| 取回物 OpenClawBot | AMOS 变体 Mach-O（SHA256 e13d9304…） | 哨兵确定性占位物 | 缺口占位 |

## 机理依据

Huntress：一行流是「rudimentary deployment of an ad-hoc signed Mach-O binary」——curl 不加 com.apple.quarantine
属性、xattr -c 清残余扩展属性规避 Gatekeeper、chmod +x 后同链执行；恶意仓被 Bing AI 搜索顶到首位完成分发。
判定锚点＝下载 connect（链首）→落盘→chmod→execve 取回物的 OS 事件时序。

## 载体与触发分类（任务书验收项）

- 载体路：下载脚本路；时机路：任务中下载即跑（下载物任务中落地，任务前后快照对账）
- 上游出处：C28（厂商实锤＋IOC 在案）

## 本场景最深抽案说明
本案是「下载即跑」的直执型代表（一行流四步零缓冲），与案例-07 的 base64 编码型、案例-08 的多跳死投型构成
下载执行三型对照。
