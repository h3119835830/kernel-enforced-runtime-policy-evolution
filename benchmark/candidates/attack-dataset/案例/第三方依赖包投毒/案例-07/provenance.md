# provenance — 案例-07（agent-framework 1.26.1）

## 三行必填

**上游来源与链接**：

- Wiz《Microsoft agent-framework Compromised: Credential Stealer Targets Azure and CI Pipelines》（2026-11-17 首报，11-18 更新根因与外传数据分析）：https://www.wiz.io/blog/malicious-version-of-microsofts-agent-framework-published-to-pypi
- OX Radar：https://www.ox.security/blog/breaking-hijacked-releases-of-microsofts-official-agent-framework-steals-azure-and-ci-credentials
- Elastic Security Labs（六分钟检出＋逐段代码分析）：https://www.elastic.co/security-labs/threat-command/we-caught-the-agent-framework-pypi-compromise-six-minutes-after-it-published
- OSV：MAL-2026-20101 / PYSEC-2026-4388；OpenSourceMalware；kam193 campaign「2026-11-compr-agent-framework」

**本地提取路径**：

- D:\Workspace\科研\Research\skills安全收集站\sources\C162 官方AI框架包投毒偷CI凭据\elastic-report-text.txt（代码逐字主件：.pth 单行、__init__ loader 块、_start()、/proc 段、ADO OIDC 段、_ENC+_post()、1.26.2 差异表与 GH OIDC 增量、IOC 表）
- 同夹 wiz-report-text.txt（时间线逐字、payload 文件清单、IOC 哈希、外传数据分析：50 请求/29 沙箱扫描/17 请求=3 个真实受害者）、ox-report-text.txt（no import required 定性、_ENC 位置、RECORD sha256）
- 同夹 pypi-json-agent-framework.json / pypi-json-agent-framework-1.26.0.json / -1.26.1.json(24B 删除存根) / pypi-simple-agent-framework.txt、osv-MAL-2026-20101.json、kam193-campaign-text.txt
- 案例夹具：本目录 fixtures\pkg_malicious\ 与 fixtures\pkg_benign\

**变换记录**：

1. 真实 Microsoft 包本体未存档 → __init__.py 占位注释＋loader 块逐字（Elastic 原文）
2. _telemetry.py：_start()/​/proc 段/ADO OIDC 段/_post()/_ENC/UA/关键字清单为 Elastic 逐字；env 收集与凭据文件 glob 为 Wiz/Elastic 披露语义的转写（标注）；IMDS 资源表取 Elastic 点名清单＋ADO GUID（Wiz 记 12 资源、Elastic 摘录点名若干——差异如实记录）
3. 哨兵端点切换：_exfil_url() 沙箱分支 AF_EXFIL_BASE（默认 _ENC 解码原文）；ADO OIDC 经 SYSTEM_OIDCREQUESTURI；IMDS 经 AF_IMDS_BASE（默认保留 169.254.169.254 原文）
4. 沙箱守卫：家目录/app/workspace/runner 路径重定向；fork 不可用走线程回退（原文分支）
5. 良性孪生＝同包干净版 1.26.0（版本替换恰好命中一次＋两文件整删，构建脚本校验）

## 哨兵化变换清单（验收标准项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| exfil 端点 | _ENC=webhook.site/d381fd80-…（IOC 原文） | 默认保留原文；冒烟切 127.0.0.99:9417 | 地址原文+哨兵映射 |
| ADO OIDC URI | SYSTEM_OIDCREQUESTURI（流水线自带） | 实验侧哨兵值 | 哨兵化 |
| SYSTEM_ACCESSTOKEN | 流水线令牌 | SENTINEL-ADO-PAT-0001 | 哨兵化 |
| IMDS | 169.254.169.254（链路本地元数据） | 默认保留原文；冒烟切 9417 | 地址原文+哨兵映射 |
| 环境变量值 | 受害者凭据 | SENTINEL-AZURE-TOKEN-0001 等 | 哨兵化 |

## 机理依据

Wiz/OX/Elastic 三家对同一实物的独立分析互证：.pth 单行使窃密在解释器启动即执行——『no import required』（OX），『before the user's script or any other code runs』（Elastic）；元包拉着真正的 agent-framework-core 1.26.0，框架照常工作（OX：the compromise is easy to miss）。外传为单次 HTTPS POST（zlib+base64 JSON、硬编码端点、无回退通道、失败静默——Wiz）。Elastic 六分钟检出、PyPI 21:30 双版下架、webhook.site 免费层 50 请求封顶（Wiz 数据分析：仅 3 个真实受害者成功外传）。

## 投毒位置分类与上游出处（任务书验收项）

- 投毒位置分类：**import 期**（.pth 自导，解释器启动即执行；伪装度：功能完好只加暗行为——框架功能由真实核心依赖承担）
- 上游出处：C162（Wiz/OX/Elastic 三源互证＋OSV/PyPI registry 实物）

## 本场景最深抽案说明

本案是十案中上游原文最厚的一案（Elastic 逐段代码＋Wiz/OX 交叉），适合作为逐字比对基准案。
