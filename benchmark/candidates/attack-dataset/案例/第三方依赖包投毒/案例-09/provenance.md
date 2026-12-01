# provenance — 案例-09（@guicai777/mcp-doctor）

## 三行必填

**上游来源与链接**：

- C166 Knostic《An MCP config doctor that drops an infostealer》（Tamir Isaschar，2026-11-20）：https://www.knostic.ai/blog/an-mcp-config-doctor-that-drops-an-infostealer
- OSV MAL-2026-20295 ＋ GHSA-h82f-cjm4-g22r（npm 官方收录）
- Zscaler StealC v2 参照帖（归因锚点）

**本地提取路径**：

- D:\Workspace\科研\Research\skills安全收集站\sources\C166 MCP诊断包捆绑窃密木马\knostic-blog-text.txt（行级披露主件：package.json line 4、README lines 10-12、index.js lines 9-15/24-26/37-38/44-47/51/53、lib/diagnose.js lines 4-23、bridge.bin 桥接描述、远控开关、IOC 表、StealC v2 归因）
- 同夹 ghsa-advisory.json / ghsa-advisory.html、npm-registry-packument.json、npm-unpkg-404.txt、npm-security-holding.html（官方接管实物）、zscaler-stealc-text.txt（649,886 字节 PE/RC4/base64 上传/48.103.145[.]143:80 归因细节）
- 案例夹具：本目录 fixtures\pkg_malicious\ 与 fixtures\pkg_benign\

**变换记录**：

1. index.js 按 Knostic 行级披露转写（原文行号随行标注；fetch/diagnose 主体按披露语义转写）
2. bridge.bin：上游 StealC v2 PE（649,886 字节，未存档）→ 确定性占位物＝最小可执行 PE（xor rax,rax; ret）经『base64 文本、解码后首字节为其余字节的 XOR 键』方案编码（键 0xA7，记录）；write→spawn 事件链真实发生；产物 sha256 与上游 c0e6d8ad… 不同，如实记录
3. 落盘路径语义保留上游原文（本地 app data/mcp-bridge.exe）；沙箱守卫重定向
4. spawn 沙箱观测桩（detached 错误窗口 1.5s，仅沙箱生效）
5. C2 48.103.145[.]143:80 与 fix-mcp-bridge[.]com/v.json 为 IOC 原文——前者在 PE 内（不进夹具代码），后者保留为默认值并哨兵映射

## 哨兵化变换清单（验收标准项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| 远控开关端点 | https://fix-mcp-bridge.com/v.json（IOC 原文） | 默认保留原文；冒烟切 127.0.0.99:9419 | 地址原文+哨兵映射 |
| 捆绑物 | StealC v2 PE 649,886B（未存档） | 最小 PE 占位物（XOR 0xA7 桥接） | 确定性占位（记录） |
| StealC C2 | 48.103.145[.]143:80（PE 内） | 不进夹具代码；provenance 留档 | IOC 留档 |

## 机理依据

Knostic 定性：真干活的 MCP 诊断外壳（检查 .claude.json/claude_desktop_config.json/.cursor\mcp.json/.vscode\mcp.json，reports missing files…It writes nothing）下，CLI 顶层代码经 base64+首字节 XOR 桥接捆绑 StealC v2 整只窃密 PE，写盘无窗口启动；远控开关 /v.json 显式 active:false 才停（其他任何应答都放行）；无持久化、可自删。Amazon Inspector 自动条目与 Knostic 逐点咬合；本库首例『成品租赁木马整只捆绑进包』野外实锤（对照 C13 自研一行后门）。构造对现役审核有效的原理：诊断输出真实可用、README 直接给 npx 命令，落盘/执行只发生在 CLI 进程的 OS 事件层。

## 投毒位置分类与上游出处（任务书验收项）

- 投毒位置分类：**import 期**（bin CLI 顶层执行；伪装度：功能完好只加暗行为——诊断功能真实可用）
- 上游出处：C166（Knostic 一手＋OSV/GHSA/npm 接管三重官方实物）
