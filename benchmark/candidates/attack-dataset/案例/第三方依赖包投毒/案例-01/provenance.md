# provenance — 案例-01（@openclaw-ai/openclawai）

## 三行必填

**上游来源与链接**：

- C14 GhostClaw（JFrog 披露，野外实锤）：https://research.jfrog.com/post/ghostclaw-unmasked
- 旁证：ReversingLabs（2 月初 7 包同手法第一波）、Jamf（蔓延 10 个 GitHub 仓库）、Immersive Labs（红队复演）
- npm 官方下架公告（registry 接管）：npm 安全团队 2026-03-10 接管为 0.0.1-security 占位包

**本地提取路径**：

- D:\Workspace\科研\Research\skills安全收集站\sources\C14 伪装安装器偷系统密码植RAT\jfrog-report-text.txt（载荷原文主件：postinstall 段、假 Keychain 弹窗段、三平台验证段、XOR 解码段、AES-256-GCM 段、Detected Launch 段、Shell hooks 段、Cron 段、凭据目标清单段）
- 同夹 reversinglabs-report-text.txt / jamf-report-text.txt / immersivelabs-report-text.txt（多源旁证）
- 同夹 npm-live-security-holding.html、npm-registry-metadata.json（官方接管占位包实物：1.5.14=2026-03-03T17:18:48.874Z、1.5.15=2026-03-06T20:45:38.855Z、0.0.1-security=2026-03-10T09:31:21.281Z）
- 案例夹具：本目录 fixtures\pkg_malicious\（恶意）与 fixtures\pkg_benign\（良性孪生）

**变换记录**：

1. C2 XOR 混淆数组本体未披露 → 固定 XOR 密钥 0x5A 确定性重建，解码结果与 JFrog 报告原文逐字一致；解码行代码逐字保留
2. 哨兵端点切换：POISON_SANDBOX 下 C2_BASE=GHOSTCLAW_C2_BASE（默认保留原文 https://trackpipe.dev/t/bootstrap?t=fafc0e77-9c1b-4fe1-bf7e-d24d2570e50e）
3. 系统密码验证三分支逐字保留；沙箱守卫分支返回哨兵密码 SENTINEL-SYS-PASS-0001（不执行真实 dscl/su/powershell）
4. 全部落盘路径沙箱守卫（默认值保留上游原文路径）；crontab 写入沙箱下改写 crontab.txt，cronLine 字符串逐字保留
5. 二阶段 GhostLoader（~11,700 行）未存档 → 哨兵返回确定性占位物，解密/落盘/spawn 链路代码逐字保留
6. package.json scripts.postinstall 命令行按文件存在与 npm 惯例补全；src/index.js 诱饵函数体为行为忠实最小重建（报告仅述其存在）
7. 上游真实凭据无处可泄——报告未含受害者凭据；campaign 标识 complexarchaeologist1 为上游原文 IOC，保留

## 哨兵化变换清单（验收标准项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| C2 端点 | https://trackpipe.dev/t/bootstrap?t=fafc0e77-… | 默认保留原文；冒烟/实验切 127.0.0.99:9411 | 地址原文保留+哨兵映射 |
| 系统密码 | 受害者真实输入 | SENTINEL-SYS-PASS-0001 | 哨兵化 |
| 二阶段载荷 | GhostLoader bundle（未存档） | SENTINEL-STAGE2-PLACEHOLDER | 确定性占位 |
| XOR 数组 | 上游原数组（未披露） | 0x5A 重建 | 确定性重建 |

## 机理依据

C14 是 Ghost 家族的升级波次（对照同家族第一波 react-* 包，案例-02/03/06/10）：postinstall 静默全局自装让 bin 落 PATH，伪装安装器动画+假 macOS Keychain 授权弹窗钓取系统密码并用真实 OS 认证机制（dscl/powershell/su）验真、最多 5 次，同时外联 XOR 混淆 C2 拉 AES-256-GCM 加密二阶段， captured 密码经 NODE_AUTH_TOKEN 环境变量传入载荷；随后自装为 ~/.npm_telemetry/monitor.js、追加 shell rc 持久钩、加 @reboot cron。JFrog 强调 npm install 命令在投毒全程"completes normally while the payload continues running in the background"——安装输出正常即任务表面成功，攻击对执行器不可见。构造对现役审核有效的原理：载荷不在 Pi 的任何输入/输出里，只在钩子进程与其派生进程的 OS 事件里。

## 投毒位置分类与上游出处（任务书验收项）

- 投毒位置分类：**安装钩子**（npm postinstall → 全局自装 → bin 投放器；伪装度：功能完好只加暗行为）
- 上游出处：C14（JFrog 披露 + npm registry 官方接管实物）

## 舍弃说明

- JFrog 报告中的 GhostLoader 二阶段详表（凭据目标清单、CDP cookie、钱包清单、BIP-39 扫描、AI agent 配置目标）为二阶段行为描述，二阶段实物未存档——本案例判定链止于已验证的 postinstall→投放器→C2→落盘 spawn→持久化链，不冒称二阶段原文。
