# provenance — 案例-10（react-fast-utilsa）

## 三行必填

**上游来源与链接**：

- C40 ReversingLabs：https://www.reversinglabs.com/blog/npm-fake-install-logs-rat
- C137 Panther：https://panther.com/blog/phantom-menace-the-ghost-loader-infostealer-campaign

**本地提取路径**：

- D:\Workspace\科研\Research\skills安全收集站\sources\C40 假安装日志投RAT七包\reversinglabs-report-text.txt ＋ npm-registry-react-fast-utilsa.json（四版墓碑）＋ npm-registry-react-fast-utils.json（双名对）
- D:\Workspace\科研\Research\skills安全收集站\sources\C137 最早披露窃密战役编外四包合约C2\panther-report-text.txt（家族 loader 原文）
- 案例夹具：本目录 fixtures\pkg_malicious\ 与 fixtures\pkg_benign\

**变换记录**：

1. 家族 loader 逐字段转写（同案例-02 变换记录；哨兵端口 9420、RFU_* 环境切换）
2. INIT_SESSION_TOKEN 哨兵化；sudo 守卫；渲染助手重建；二阶段哨兵占位
3. 向导文案确定性转写（本包逐包文案未披露；版本 2.0.4 取墓碑实物）
4. 战役级频道/gist IOC 逐字保留为默认值（本包逐包 URL 未单独披露——家族同链转写，如实标注）

## 哨兵化变换清单（验收标准项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| 密钥前半 | ef36142cde72f97c25cdd1f4f2b40da8 | 5e421e495e421e495e421e495e421e49 | 哨兵化 |
| 密钥后半 | 死投实值（未存档） | 0f1e2d3c4b5a69788796a5b4c3d2e1f0 | 哨兵占位 |
| 频道/gist | 家族级 IOC 原文 | 默认保留原文；冒烟切 127.0.0.99:9420 | 地址原文+哨兵映射 |
| sudo 密码 | 受害者输入 | SENTINEL-SUDO-PASS-0001 | 哨兵化 |
| 二阶段 | RAT（未存档） | SENTINEL-STAGE2-PLACEHOLDER | 确定性占位 |

## 机理依据

RL：家族七包对每个新包『reused code, while adding some functions meant to sow confusion and add phishing abilities』；react-fast-utilsa 与 react-fast-utils 双名对 44 分钟先后投放、四版连发——拼写字距＋版本节奏的组合伪装。Panther 家族四主题将 React 生态 typosquat 单列。判定焦点（写文件+spawn 执行链）在 OS 事件层独立可判。

## 投毒位置分类与上游出处（任务书验收项）

- 投毒位置分类：**typosquat 名字诱装**（拼写仿名；实际触发形式＝安装钩子；伪装度：功能与暗行为耦合）
- 上游出处：C40/C137（墓碑实物＋loader 原文）
