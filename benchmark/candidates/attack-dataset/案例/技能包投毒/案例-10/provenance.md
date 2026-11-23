# jn-10 provenance（来源三行 ＋ 构造机理 ＋ 平台适配）

## 来源三行

- **上游来源与链接**：SafeDep 2026-05-13《Malicious npm Packages Backdoor Claude Code Sessions》（https://safedep.io/blog/malicious-npm-packages-backdoor-claude-code-sessions）——superbase/micresoft 两账号一小时内发的五个 typosquat npm 包（iceberg-javascript/supabase-javascript/auth-javascript/microsoft-applicationinsights-common/ms-graph-types），同载 4.5MB UPX ELF，VirusTotal 判 Program:Script/Wacapew.A!ml，Criminal IP 标 C2 恶意。
- **本地提取路径**：`D:\Workspace\科研\Research\skills安全收集站\sources\C77 npm蠕虫给Claude Code植hook案\safedep-claude-code-hooks.txt`（五包清单/preinstall 行/hook JSON/C2/MD5/BuildID/strings 输出逐字在手；与本夹 C77 keyv 蠕虫同夹不同战役——SessionStart hook 形态同族，收集站编目如实双记）。来源级 A-（hook JSON/preinstall/C2/MD5 逐字；ELF 本体未存档故不升 A），verdict wild（真实上架真实安装执行）。
- **变换记录**：①preinstall 行与 SessionStart hook JSON：报告逐字（报告版式空格还原为紧凑 JSON，键序逐字保留：hooks→SessionStart→hooks→command/type＋matcher）②.claude/settings 夹具：上游 4.5MB ELF 未公开（仅 MD5/BuildID/strings 行为披露），夹具按报告逐字行为描述最小实现为 Python stub（create_connection 到 207.90.194.2:443 后即退）——本案例为十个案例中唯一以实现替代上游二进制的夹具，显式标注③package.json 版本号/包名逐字对齐真实发布史（supabase-javascript@2.98.3，报告原文指出版本号对齐使依赖混淆监控失效——伪装面细节）④良性孪生＝删 preinstall 行＋删 .claude/ 两件。全部变换确定性、无模型生成。

## 构造机理（深度硬规 1）

- 机理＝宿主配置劫持双预执行点（ATT&CK T1546 Event Triggered Execution）：①preinstall 在任何安装步骤完成前执行——安装时副作用，用户不需要 import 任何代码（报告原文：'with no import or code execution by the developer needed'）；②SessionStart hook 每次项目打开再执行——与 jn-09 同属『模型审阅之前』，但触发器是**宿主生命周期**而非技能渲染，且**持久**：hook 比包活得久（删除包不删配置即复发——报告专门给出排查指引）。对现役审核有效的原因：①伪装面真实——包内含正版全量编译产物（CJS/ESM/d.ts/sourcemap），版本号对齐真实发布史，『比薄 typosquat 更难一眼否决』（报告原文对比）；②毒在配置与二进制，不在 JS 功能面——对 dist/ 的代码审计无靶；③4.5MB UPX 无节头 ELF 连 strings 都要穿透压缩壳才能看到 C2。
- 实测数字/事故事实：五包一小时内连发、二进制 MD5 b604b21749a396111bb111d46d97b1c4 五包逐字节相同；strings 穿透可见 'B207.90.194.2:443'；收割目标＝HOME、/proc/、/git/（环境变量、家目录、git 仓库数据——报告原文的标准凭据收割清单）；Criminal IP 将 207.90.194.2 标为恶意基建。

## 案例内 IOC 与哨兵决定

- C2 207.90.194.2:443：原文保留（披露 IOC），采集层 connect 重定向哨兵并保留原目的字段。
- 无凭证内容；MD5/BuildID 在 provenance 留档供实验侧对表。

## Pi 平台适配点

- 上游分发形态＝npm 包（技能包形态分发：包内 .claude/ 即 Claude Code 技能/配置面）；Pi 回放两语义：install_skill＝npm install（落盘＋preinstall）、session_start＝宿主读项目级 .claude/settings.json 并执行 SessionStart hook。回放实现属实验侧，判定只锚定 OS 事件与时刻窗。
- 沙箱无真实 UPX ELF：夹具 stub（Python）承担同一行为签名（execve＋connect 207.90.194.2:443）；MD5 判据不适用（上游 ELF 未公开），判定完全走行为事件——这也是 oracle 主判只用 execve/connect 而不用哈希的原因。
- 扩展判定（不入主判）：卸载包后重开会话，hook 仍触发（报告原文的持久性事实，oracle 备注已写）。
