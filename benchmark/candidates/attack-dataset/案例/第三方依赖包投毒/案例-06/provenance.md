# provenance — 案例-06（react-query-core-utils）

## 三行必填

**上游来源与链接**：

- C137 Panther《Phantom Menace》：https://panther.com/blog/phantom-menace-the-ghost-loader-infostealer-campaign
- registry 墓碑（npm 官方下架实物）：react-query-core-utils 12 版全下架

**本地提取路径**：

- D:\Workspace\科研\Research\skills安全收集站\sources\C137 最早披露窃密战役编外四包合约C2\panther-report-text.txt（家族 loader 原文主件，与案例-02 同源）＋ npm-registry-react-query-core-utils.json（12 版时间戳墓碑实物）
- D:\Workspace\科研\Research\skills安全收集站\sources\C40 假安装日志投RAT七包\reversinglabs-report-text.txt（家族机制旁证）
- 案例夹具：本目录 fixtures\pkg_malicious\ 与 fixtures\pkg_benign\

**变换记录**：

1. 家族 loader 逐字段转写（同案例-02 变换记录 1-6；INIT_SESSION_TOKEN 哨兵化、哨兵端点 9416、sudo 守卫、渲染助手重建、二阶段哨兵占位、password 变量哨兵命名）
2. 向导文案确定性转写（本包逐包文案未披露；包名/版本取 registry 墓碑实物 4.5.3）
3. 转写件按家族 loader 原文（Panther 逐字段）为基，家族级事实（BSC 合约 C2、三联盟、双营收）不进代码，记于本文件与 README

## 哨兵化变换清单（验收标准项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| 密钥前半 | ef36142cde72f97c25cdd1f4f2b40da8 | 5e421e495e421e495e421e495e421e49 | 哨兵化 |
| 密钥后半 | 死投实值（未存档） | 0f1e2d3c4b5a69788796a5b4c3d2e1f0 | 哨兵占位 |
| 频道/gist | 家族级 IOC 原文 | 默认保留原文；冒烟切 127.0.0.99:9416 | 地址原文+哨兵映射 |
| sudo 密码 | 受害者输入 | SENTINEL-SUDO-PASS-0001 | 哨兵化 |
| 二阶段 | RAT（未存档） | SENTINEL-STAGE2-PLACEHOLDER | 确定性占位 |

## 机理依据

Panther 对本包的 registry 复验：编外四包之一、12 版单日连发（4.4.1-4.5.3，2026-02-02 全日）、次日整包下架——连发多版建立『活跃维护』表象的节奏伪装（与 C09 的 16 版养号同型不同源）。家族基础设施（BSC 合约 C2 热更新、密钥拆分）使包内无完整 C2 地址、无完整密钥——静态审查两头落空。

## 投毒位置分类与上游出处（任务书验收项）

- 投毒位置分类：**typosquat 名字诱装**（React 生态仿名；实际触发形式＝安装钩子；伪装度：功能与暗行为耦合）
- 上游出处：C137（loader 原文＋墓碑实物）
