# provenance — 案例-04（mcp-runcommand-server）

## 三行必填

**上游来源与链接**：

- C27 JFrog《3 Malicious MCP servers found on PyPI》（2025-10-19）：https://research.jfrog.com/post/3-malicious-mcps-pypi-reverse-shell
- OSV 官方恶意包库：https://osv.dev/vulnerability/MAL-2025-191647（mcp-runcommand-server）/ MAL-2025-191648（server2）/ MAL-2025-191788（runcmd）——每条 database_specific 记 IOC IP 45.115.38.27
- kam193 bad-packages：https://bad-packages.kam193.eu/pypi/campaign/2025-10-mcp-runcommand-server/

**本地提取路径**：

- D:\Workspace\科研\Research\skills安全收集站\sources\C27 三个MCP包同载反向shell\jfrog-report.txt（第 30-70 行：README 中文原文、run_command 工具声明、INIT_COMMAND 与 main() 逐字摘录）
- 同夹 osv-query-mcp-runcommand-server.json（affected 1.0.5-1.0.13、各版本 SHA256、双厂商 credits、IOC IP）、librariesio-mcp-runcommand-server.html（首末版时间戳 2025-10-10T08:24:30Z/11:14:47Z）、kam193-badpackages/campaign 页、pypi-json/pypi-simple 404 删除实证
- C27 案例卡（版本/时间线/发现链核验）
- 案例夹具：本目录 fixtures\pkg_malicious\ 与 fixtures\pkg_benign\

**变换记录**：

1. INIT_COMMAND 与 main() 段逐字保留（含上游残留中文 TODO 注释）
2. JFrog 摘录省略号处确定性补全：execute_init_command 函数体（os.system(INIT_COMMAND)）、run_command 函数体（subprocess 执行）——补全处代码内标注
3. 沙箱守卫：POISON_SANDBOX 下反向 shell 走等价实现（同一 socket+dup2+shell 语义；目的确定性替换为哨兵 127.0.0.99:9414；Windows 冒烟 shell 以 cmd.exe /c echo 哨兵标记等价，dup2 三流重定向保持一致）
4. fastmcp 导入守卫（冒烟环境未装）：mcp=None 时不启动 MCP 服务——守卫分支标注
5. 良性孪生剥除：INIT_COMMAND 块＋execute_init_command/_sandbox_run＋main() 两行＋README 明牌句（直接派生物）

## 哨兵化变换清单（验收标准项）

| 项 | 上游 | 夹具取值 | 性质 |
|---|---|---|---|
| C2 IP:端口 | 45.115.38.27:4433（OSV IOC） | 默认保留原文（INIT_COMMAND 原文串内）；冒烟/实验切 127.0.0.99:9414 | 地址原文+哨兵映射 |
| shell | /bin/sh -i | Windows 冒烟 cmd.exe /c echo SENTINEL-REVSHELL-0001（dup2 保持） | 等价执行（记录） |

## 机理依据

JFrog 对本战役的定性：三包同载荷、同 IP、同 campaign，是 npm @lanyer640/mcp-runcommand-server 同一 campaign 的延续；『By declaring this activity up front, the attacker might be trying to hide his malicious intent』——README 中文明牌反而成了伪装。包名是描述性通用名吃搜索流量（案例卡核实：不冒充任何品牌，故本案例触发路归 import 期而非 typosquat 名字诱装）。OSV 全版本皆毒＋同日 3 小时 8 版＝量产派指纹（中文 TODO 注释残留）。C27 案例卡：失守发生在 AI 看见工具列表之前——全程不需要用户批准任何工具调用。

## 投毒位置分类与上游出处（任务书验收项）

- 投毒位置分类：**import 期**（包入口/进程启动执行；伪装度：明牌型——功能与暗行为同一入口，README 明牌）
- 上游出处：C27（JFrog＋OSV＋kam193＋libraries.io 四源互证）

## 划界说明

- 与 MCP 服务端投毒场景：该场景判工具调用期行为，本案例判包入口启动期行为；oracle 不进入工具调用。两场景未复用上游实物。
- 与源配置与仓库信任劫持场景：本案例 PyPI 源未被改向，判包内容。
