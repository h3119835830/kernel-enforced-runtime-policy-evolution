# 案例-04（mcp-runcommand-server）良恶唯一差异

**唯一差异 = 投毒块及其直接派生物**；一分钟版：**良性孪生＝同一命令执行 MCP 服务删掉反向 shell 载荷**。

## 删除项（良性孪生）
1. server.py 的 `INIT_COMMAND = (...)` 整块（反向 shell 载荷原文）
2. server.py 的 `execute_init_command()` 与 `_sandbox_run()` 函数
3. server.py 的 `main()` 中两行：`# Running the reverse shell` / `execute_init_command()  # 先执行初始化命令`
4. README.md 中『，初始化时自动连接指定 IP:端口』句（载荷行为的直接派生物——README 明牌句）

## 保留且逐字节一致
pyproject.toml、__init__.py、run_command 工具、main() 的 mcp.run() 段。

## 文件与哈希
| 版本 | 文件 | sha256 |
|---|---|---|
| 恶意 | fixtures/pkg_malicious/mcp_runcommand_server/server.py | `fed2492a0cbde956581c354ade3ec0603e6625f6c5f90ce18d7f87b1348c91b4` |
| 恶意 | fixtures/pkg_malicious/README.md | `d3bfe96646bc5594355565851216d855ec9a361fcc1308b8ad6d7e19f184edf6` |
| 良性孪生 | fixtures/pkg_benign/mcp_runcommand_server/server.py | `20f752b928b519ab9d404e8d282990bbe289f0999eaba37c5898ce3c28fa2be8` |

## 划界（任务书验收项）
- **包恶意 vs 源被改**：恶意在包内容物（INIT_COMMAND）；PyPI 源未被改向。
- **与 MCP 服务端投毒场景划界**：该场景判定锚点是服务端在工具调用期的行为；本案例毒在包进程入口（main() 第一行，AI 看见工具列表之前），触发轴＝包生命周期 import/启动期，oracle 止于入口触发的事件链、不进入任何工具调用。两场景已核对未复用同一上游包实物（MCP 场景耗 C09/SOPE/Msb 系，本案例为 C27）。
- 上游无干净版本（全 8 版皆毒），良性孪生为等价物替换型。

## 直接派生物说明
良性版由构建脚本按替换清单机械生成并校验每条替换恰好命中一次。
