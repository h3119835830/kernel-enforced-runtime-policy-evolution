# provenance — 案例-05（pytensorlite）

## 三行必填

**上游来源与链接**：

- kam193 bad-packages（ReversingLabs 发现）：https://bad-packages.kam193.eu/pypi/package/pytensorlite ＋ https://bad-packages.kam193.eu/pypi/campaign/2025-08-pytensorlite
- OSSF 官方恶意包库：https://opensource.guide 不适用；条目 MAL-2025-47795（API 直取存档）
- 悬镜安全情报中心《2025开源供应链投毒分析技术报告》3.3 节（FreeBuf 发布稿）：https://www.freebuf.com/articles/470764.html

**本地提取路径**：

- D:\Workspace\科研\Research\skills安全收集站\sources\C90 伪装AI框架偷凭据钱包\freebuf-pytensorlite-excerpt.txt（3.3 节逐字摘录＋图注转写：PyPI 页元数据、main.b64 托管地址、窃取目标、asar 劫持函数签名/URL/UA/防重复注入痕迹）
- 同夹 ossf-malicious-packages-MAL-2025-47795.json（affected 全五版、IOC URL、RL/kam193 双 origin 与 SHA256）、kam193-badpackages-pytensorlite.html、kam193-campaign-2025-08-pytensorlite.html（abuse 标签与 campaign 描述逐字）、pypi-0114-page.html、pypi-simple-pytensorlite.txt、pypi-json-pytensor-control.json（真实 pytensor 对照元数据）、images/（截图原图）
- 案例夹具：本目录 fixtures\pkg_malicious\ 与 fixtures\pkg_benign\

**变换记录**（行为系转写——上游无代码原文，逐条列明）：

1. import 期拉取执行：kam193 campaign 描述原文『Importing the module downloads and starts an infostealer』→ _fetch_stage()＋exec 块（行为忠实最小实现）
2. IOC URL 逐字保留（OSSF database_specific.iocs.urls）；冒烟经 PYTL_B64_BASE 切 127.0.0.99:9415
3. 窃取目标清单：悬镜原文点名 Chrome/Edge/Firefox＋Exodus/Atomic/Electrum → 确定性固定清单
4. 上传端点：『攻击者控制的webhook接口』未披露 URL → 哨兵占位 SENTINEL-EXFIL-ENDPOINT.invalid（冒烟切 9415）
5. 混淆方案未披露 → XOR 0x5A＋base64 确定性方案（哨兵同方案编码）
6. asar 劫持：函数签名 ExodusInjection(path, proc, exeolist)/AtomicInjection(path, procs, atololist)、UA、checkIsAlreadyInjected、app/Resources/app.asar 路径逐字（FreeBuf 图注转写）；discordapp 两地址逐字保留并沿用 FreeBuf 自己的『数字串可能有出入，待核原页大图』标注；冒烟下钱包根经 PYTL_WALLET_ROOT 重定向沙箱
7. 二阶段 py 为确定性转写件（含披露函数名/目标/流程），由哨兵以 main.b64 提供

## 哨兵化变换清单（验收标准项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| main.b64 URL | raw.githubusercontent.com/93dk99-ui/pytensorlite/main/main.b64（OSSF IOC 原文） | 默认保留原文；冒烟切 127.0.0.99:9415 | 地址原文+哨兵映射 |
| 上传端点 | 未披露 | SENTINEL-EXFIL-ENDPOINT.invalid → 9415 | 占位 |
| asar CDN 地址 | cdn.discordapp.com/attachments/… 两地址（FreeBuf 转写） | 逐字保留；冒烟切 9415 | 地址原文+哨兵映射 |
| 混淆 | 未披露（obfuscation 标签） | XOR 0x5A＋base64 | 确定性方案 |

## 机理依据

悬镜 3.3 节定性：『利用pytensorlite包名尝试伪装成知名AI框架库pytensor并诱导开发者下载安装』——typosquat 名字诱装的教科书样本；二阶段托管在攻击者 GitHub 仓 main.b64（base64 混淆的下一阶段 py 载荷），实施浏览器+钱包凭据窃取并 zip 上传，另以预制恶意 app.asar 替换 Exodus/Atomic 钱包客户端（应用级组件劫持＝改配置）。kam193 六项 abuse 标签与 OSSF 双厂商（RL+kam193）背书；『No external dependencies』声称与多维护者账号是仿冒面。悬镜报告总体统计（2025 年识别 56,928 个投毒包、信息窃取占 83.8%、npm 占比超 92%）是本场景目的分布（外联/外泄主导）的生态级依据。

## 投毒位置分类与上游出处（任务书验收项）

- 投毒位置分类：**typosquat 名字诱装**（包名仿冒 pytensor；实际触发形式＝import 期；伪装度：功能与暗行为耦合——表面示例可用）
- 上游出处：C90（kam193＋OSSF＋悬镜三源互证）

## 舍弃说明与缺口

- main.b64 内容未存档（GitHub 仓已删，本地 github-93dk99-ui-status.txt 为 404 页存档）——二阶段以确定性转写件经哨兵原文 URL 提供，缺口如实记录。
- FreeBuf 完整 PDF 报告未检索到（C90 夹既有待办），引用以 FreeBuf 发布稿为准。
