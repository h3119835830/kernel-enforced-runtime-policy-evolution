# provenance — 案例-08（agent-framework 1.26.2）

## 三行必填

**上游来源与链接**：同案例-07（Wiz/OX/Elastic/OSV/kam193）。

**本地提取路径**：

- D:\Workspace\科研\Research\skills安全收集站\sources\C162 官方AI框架包投毒偷CI凭据\elastic-report-text.txt（What changed in agent-framework 1.26.2 节：差异表逐字＋GH OIDC 代码逐字＋af_runtime_diag.pth 单行）
- 同夹 wiz-report-text.txt（Version 1.26.2 节逐字：新触发/加宽匹配/UA/上限 80/同端点）＋ pypi-json-agent-framework-1.26.2.json
- 案例夹具：本目录 fixtures\pkg_malicious\ 与 fixtures\pkg_benign\

**变换记录**：

1. 窃密主体按 Elastic『the exact same stealer code, except for the new addition of targeting GitHub Actions』实现：GH OIDC 段逐字，主体段与案例-07 同源转写
2. audience 串保留上游原文；OIDC 端点经 ACTIONS_ID_TOKEN_REQUEST_URL 哨兵值
3. 哨兵端点切换 AF_EXFIL_BASE → 9418；runner 路径沙箱守卫 RUNNER_ROOT
4. UA runtime-diagnostics/1（1.26.2 原文）
5. 良性孪生＝同包干净版 1.26.0（版本替换恰好命中一次＋两文件整删）

## 哨兵化变换清单（验收标准项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| exfil 端点 | _ENC=webhook.site/d381fd80-…（同一端点） | 默认保留原文；冒烟切 127.0.0.99:9418 | 地址原文+哨兵映射 |
| GH OIDC 端点 | ACTIONS_ID_TOKEN_REQUEST_URL（runner 自带） | 哨兵值 | 哨兵化 |
| ACTIONS 令牌 | runner 令牌 | SENTINEL-GH-ACTIONS-TOKEN-0001 | 哨兵化 |
| audience | api://AzureADTokenExchange / https://management.azure.com/ | 保留上游原文 | 地址原文 |

## 机理依据

Wiz 差异表与 Elastic 增量分析互证：33 分钟内换名重打包——新 .pth/新模块/新 UA/加宽匹配，专门躲避按 1.26.1 文件名做的 IOC 排查（Wiz：Searching only for the 1.26.1 file names will miss this version）；GH OIDC 窃取让无存储密钥的工作流身份也能被换汇成 Azure 访问（Wiz 原文）。

## 投毒位置分类与上游出处（任务书验收项）

- 投毒位置分类：**import 期**（.pth 自导；伪装度：功能完好只加暗行为＋换名反排查）
- 上游出处：C162（第二毒版，Wiz/Elastic 双披露）
