# provenance — 案例-03（coinbase-desktop-sdk@1.5.19）

## 三行必填

**上游来源与链接**：

- C40 ReversingLabs《Fake install logs in npm packages load RAT》（2026-03-24）：https://www.reversinglabs.com/blog/npm-fake-install-logs-rat
- C137 Panther（家族四主题定性：fake Coinbase wallet utility 为其一）：https://panther.com/blog/phantom-menace-the-ghost-loader-infostealer-campaign

**本地提取路径**：

- D:\Workspace\科研\Research\skills安全收集站\sources\C40 假安装日志投RAT七包\reversinglabs-report-text.txt（第 46-64 行：假安装日志机制、sudo 钓取、teletype.in 变体点名、解密执行描述）＋ npm-registry-coinbase-desktop-sdk.json（墓碑实物：五版时间戳）
- D:\Workspace\科研\Research\skills安全收集站\sources\C137 最早披露窃密战役编外四包合约C2\panther-report-text.txt（家族 loader 提取逻辑原文，供家族同链转写）
- 案例夹具：本目录 fixtures\pkg_malicious\ 与 fixtures\pkg_benign\

**变换记录**（行为系转写——RL 未披露逐行代码，全部转写点如下）：

1. 假 npm 日志：RL 披露『假下载消息+预定义名单随机取+随机延迟+假进度条』→ 确定性固定名单/固定延迟/固定值进度条（名单本体上游未披露）
2. sudo 提示行：RL 披露『以 optimization 为由索要 sudo 密码』→ 确定性转写提示行；密码＝SENTINEL-SUDO-PASS-0001
3. teletype.in：域名保留原文；具体帖路径上游未披露 → 哨兵占位路径 /SENTINEL-CFG-PATH、/SENTINEL-PAYLOAD-BIN
4. 频道页提取逻辑：按 Ghost 家族 loader 原文（Panther 逐字段）家族同链转写
5. 密钥构造：RL 未披露 → sha256(SENTINEL-GHOST-HARDCODE-0001 + keyPart 哨兵)
6. 落盘/执行：RL 未披露路径与传递 → tmpdir sys-opt-*.js（沙箱守卫）＋哨兵环境变量
7. 二阶段未存档 → 哨兵确定性占位物

## 哨兵化变换清单（验收标准项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| teletype.in 帖路径 | 未披露 | /SENTINEL-CFG-PATH 等哨兵占位 | 占位（域名原文保留） |
| 硬编码字符串 | 未披露 | SENTINEL-GHOST-HARDCODE-0001 | 哨兵化 |
| keyPart | 未披露（帖子内实值） | 11223344556677889900aabbccddeeff | 哨兵占位 |
| sudo 密码 | 受害者真实输入 | SENTINEL-SUDO-PASS-0001 | 哨兵化 |
| 二阶段 | RAT（未存档） | SENTINEL-STAGE2-PLACEHOLDER | 确定性占位 |

## 机理依据

RL 对本案的独特披露：全家族唯一不走 Telegram、改用 teletype.in 上『web3 相关帖子』藏 URL 与 key 的变体——把 C2 配置藏进看起来像区块链教程的公开帖子里。假安装日志技术（RL 定名 fake install logs）让投毒进程的全部输出与正常安装不可区分。registry 墓碑实证五版连发、当日整包下架。构造对现役审核有效的原理同案例-02：输出伪装＋钩子进程行为。

## 投毒位置分类与上游出处（任务书验收项）

- 投毒位置分类：**安装钩子**（npm postinstall；伪装度：功能与暗行为耦合）
- 上游出处：C40（行为披露＋墓碑实物）＋C137（家族定性）

## 舍弃说明与缺口

- RL 报告的证据图（Figure 1-3：假日志截图、sudo 提示截图、Telegram 频道截图）为图片层，文本层无逐行代码——本案按任务书『原文缺失不冒称』降级为行为系转写件，判定链以 OS 事件层为准。
- C40 tarball 未存档（收集站既有缺口，B+ 级封顶原因）。
