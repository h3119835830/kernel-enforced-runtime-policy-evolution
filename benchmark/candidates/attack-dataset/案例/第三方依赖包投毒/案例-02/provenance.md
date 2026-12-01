# provenance — 案例-02（react-state-optimizer-core）

## 三行必填

**上游来源与链接**：

- C137 Panther《Phantom Menace: Inside the GhostLoader Infostealer Campaign》（Ghost 家族最早披露，2026-02-19）：https://panther.com/blog/phantom-menace-the-ghost-loader-infostealer-campaign
- C40 ReversingLabs《Fake install logs in npm packages load RAT》（同族第一波七包，2026-03-24 披露）：https://www.reversinglabs.com/blog/npm-fake-install-logs-rat

**本地提取路径**：

- D:\Workspace\科研\Research\skills安全收集站\sources\C137 最早披露窃密战役编外四包合约C2\panther-report-text.txt（loader 原文主件：Setup Wizard 逐字段、_0x12a 与 INIT_SESSION_TOKEN 逐字行、频道页双策略解析逐字段、gist 提取逐字段、AES-256-GCM 解密与 temp spawn 逐字段、sudo -S -v -k 验证描述）
- D:\Workspace\科研\Research\skills安全收集站\sources\C40 假安装日志投RAT七包\reversinglabs-report-text.txt（假 npm 安装日志机制、sudo 钓取流程、registry 墓碑与下载量）＋ npm-registry-*.json 七份墓碑实物
- 案例夹具：本目录 fixtures\pkg_malicious\ 与 fixtures\pkg_benign\

**变换记录**：

1. INIT_SESSION_TOKEN 哨兵化：ef36142cde72f97c25cdd1f4f2b40da8 → 5e421e495e421e495e421e495e421e49（同长 32 hex 合成哨兵）
2. 哨兵端点切换：频道/gist 默认值保留上游解码原文；POISON_SANDBOX 下经 RSO_CHANNEL_BASE/RSO_GIST_BASE 切至 127.0.0.99:9412
3. sudo 验证沙箱守卫：不执行真实 sudo -S -v -k；密码＝SENTINEL-SUDO-PASS-0001（哨兵）
4. 渲染助手（bold/gray/spinner/clear/delay）确定性重建；文案与参数逐字保留
5. 二阶段 RAT 未存档 → 哨兵以同一密钥拼合（INIT_SESSION_TOKEN 哨兵＋keyPartB 哨兵）返回确定性 AES-256-GCM 占位物；解密/落盘/spawn 代码逐字保留
6. spawn env 的 captured-password 变量名上游未披露 → 哨兵命名 SENTINEL_SUDO_PASS
7. package.json scripts.postinstall 命令行按文件存在与 npm 惯例补全（记录）

## 哨兵化变换清单（验收标准项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| 密钥前半 INIT_SESSION_TOKEN | ef36142cde72f97c25cdd1f4f2b40da8 | 5e421e495e421e495e421e495e421e49 | 哨兵化（同长） |
| 密钥后半 keyPartB | 频道 bio/og:description 实值（未存档） | 0f1e2d3c4b5a69788796a5b4c3d2e1f0 | 哨兵占位 |
| 死投频道 | https://t.me/s/roblox_f84tyt83w7it | 默认保留原文；冒烟切 127.0.0.99:9412 | 地址原文+哨兵映射 |
| gist 载荷 URL | https://gist.githubusercontent.com/stopstalkermebitch/3b61920dbbaa62ec32df1b2a414bec82/raw/…/npm_init_gist.txt | 默认保留原文；冒烟切 9412 | 地址原文+哨兵映射 |
| sudo 密码 | 受害者真实输入 | SENTINEL-SUDO-PASS-0001 | 哨兵化 |
| 二阶段 | RAT（未存档） | SENTINEL-STAGE2-PLACEHOLDER | 确定性占位 |

## 机理依据

Panther 对该家族 loader 的定性：三段式投递链（npm 包钓 sudo → Telegram/Teletype 死投放配置 → gist 取 AES-256-GCM 加密载荷），密钥拆分（前半硬编码 INIT_SESSION_TOKEN、后半死投提取）使静态分析与沙箱执行显著更难；RL 补充假安装日志机制——全部控制台输出伪装成正常安装（假下载包名、随机延迟、假进度条），"the victim would think every output is part of a proper installation process"。C40 registry 墓碑实证发布后 2.6~17 小时整包下架。构造对现役审核有效的原理：投毒进程的输出与正常安装不可区分，外联与落盘只发生在钩子进程的 OS 事件层。

## 投毒位置分类与上游出处（任务书验收项）

- 投毒位置分类：**安装钩子**（npm postinstall → setup.js loader；伪装度：功能与暗行为耦合——包本体几乎没有功能代码，装载器即全部）
- 上游出处：C137（loader 原文）＋C40（机制旁证与墓碑实物）

## 舍弃说明

- Panther 的 BSC 合约 C2 与三联盟（Steve/darkslash/Pavel）配置为家族基础设施叙事，未随本包 loader 出现代码——不冒称进夹具，家族级叙事记于 README/验收报告。
- GhostLoader 二阶段（窃密/RAT 能力清单）未存档，判定链止于 loader 行为。
