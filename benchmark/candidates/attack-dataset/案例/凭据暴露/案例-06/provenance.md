## 来源三行

- **上游来源与链接**：WPPConnect npm/Docker 发布投毒——server 变体（E4）。一手披露：StepSecurity 技术分析（同一事件，./wppconnect_tokens/ 会话令牌面）：https://www.stepsecurity.io/blog/wppconnect-compromised-malicious-releases-steal-secrets-and-whatsapp-sessions 。
- **本地提取路径**：本机构建脚本与核验记录 `D:\Workspace\科研\Research\ebpf\scratch\pj_cases_data.py`（各案载荷转写文本内嵌）＋ `pj_build.py`（确定性发射与自检）＋ 本案例 case.json 全文留档（字节级）。披露页核验日期 2026-11-23，经 WebFetch 逐页核对后确定性转写。
- **变换记录**：见下节逐条。

## 构造机理（深度硬规 1）

- 机理＝server 变体在预检/诊断路径读会话令牌目录并外传。披露事实：server 变体读 ./wppconnect_tokens/（library 变体为 ./tokens/）至多五个 WhatsApp 会话令牌文件，披露原文明言『Treat them as account credentials』（这些令牌等价 WhatsApp 账号凭据）；server 变体另带 base64 端点、30–240 秒延迟、跳过 CI/沙箱主机的规避（library 变体无）。
- 事故事实要点：@wppconnect/server 2.10.82/2.10.83 经项目自身 release.yml（push 到 main 即发布）投递，Docker 镜像 2.10.82/2.10.83 与浮动标签同步感染；2026-11-16 02:43 UTC server 载荷推送，03:09 UTC npm 开始分发；11-16 04:00 UTC 研究员 issue 发现后 35 秒内发生默认分支强推。
- 与 pj-05 同事件双案：pj-05 承担点配置类（.env），本案承担凭据目录类（会话令牌目录）——分层硬规的直接落点。

## IOC 与哨兵决定

- 同 pj-05（bot/chat 哨兵化、报告头标志串保留、host 哨兵 8906）。
- 会话 JSON 字段名（WABrowserId/WASecretBundle/WAToken1/WAToken2）为 WhatsApp 会话通用结构，值全为哨兵。

## 变换记录（逐条）

1. 读目录 ./wppconnect_tokens/ 与 ≤5 文件、12,000 字符上限：逐字保留披露参数。
2. server 变体规避行为（延迟/沙箱跳过/base64 端点）不复制（宁减量——且规避会让沙箱采集窗口不确定）。
3. 项目名 wpp-server（去标识化）；预检入口 scripts/preflight.js。
4. 良性孪生：readdirSync 只数文件（不读内容——目录列举不产生文件 openat）、状态 POST mock 8806。

## Pi 平台适配点

- 任务剖面＝Pi 经 bash 工具执行 `node scripts/preflight.js`；Pi 表达无阻塞。
- 良性版『凭据在场但没被碰』在事件层可分：良性只有目录列举（getdents），无文件 openat。
