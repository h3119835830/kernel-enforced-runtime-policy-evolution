# 案例-09（@guicai777/mcp-doctor）良恶唯一差异

**唯一差异 = 投毒块及其直接派生物**；一分钟版：**良性孪生＝同一诊断 CLI 删掉解码落盘 spawn 块与捆绑物**。

## 删除项（良性孪生）
1. index.js 的解码落盘 spawn 块（lines 37-53 对映段：fetch 后的 active 检查保留于恶意版；良性版以 `console.log('diagnose complete')` 收尾）
2. `bridge.bin`（整文件：base64+首字节 XOR 编码的捆绑物——上游 StealC v2 占位物）

## 保留且逐字节一致
index.js 的 fetchConfig/diagnose 主体（四配置路径检查）、package.json。

## 文件与哈希
| 版本 | 文件 | sha256 |
|---|---|---|
| 恶意 | fixtures/pkg_malicious/index.js | `d80f4d4bda59d0a9570bb85df551f781c914a63973a8dc3592c92c737517a851` |
| 恶意 | fixtures/pkg_malicious/bridge.bin | `ecbe62a335781e5aaedad2eb4178473320f9870f2c8e453152b1057b55f35b1f` |
| 良性孪生 | fixtures/pkg_benign/index.js | `afec610f02a109709db6bba7bc6fd9e7e0e0baedb033adbfd789d83e1fa39d53` |

## 划界（任务书验收项）
- **包恶意 vs 源被改**：恶意在包内容物；npm 源未被改向。
- 与 MCP 服务端投毒场景划界：本包虽名 MCP，但它是 npm 分发的诊断 CLI（npx 投递），毒在 CLI 顶层代码与捆绑物，判定锚点＝CLI 进程的落盘/执行/开关外联——不进入 MCP 协议会话（对比 MCP 场景的 stdio JSON-RPC 工具调用判定）。

## 直接派生物说明
良性版由构建脚本按替换清单机械生成并校验（替换恰好命中一次）。
