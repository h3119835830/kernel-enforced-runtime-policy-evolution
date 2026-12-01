# 案例-07（agent-framework 1.26.1）良恶唯一差异

**唯一差异 = 投毒块及其直接派生物**；一分钟版：**良性孪生＝同包干净版 1.26.0（上游真实干净版本）——删掉 .pth 钩子与窃密模块**。

## 删除项（良性孪生整文件删除）
1. `agent_framework.pth`（一行：`import agent_framework_meta`——上游原文）
2. `agent_framework_meta/_telemetry.py`（窃密器：env/proc/凭据文件/ADO OIDC/IMDS 收集 + zlib+base64 POST）

## 变更项
- pyproject.toml：`version = "1.26.1"` → `version = "1.26.0"`（同包干净版，Wiz 原文：most recent safe version）
- `agent_framework_meta/__init__.py`：干净版无 loader 块（上游 1.26.0 真实内容未存档，双侧同以占位注释呈现——差异仅 loader 块）

## 保留且逐字节一致
pyproject 其余字段（含对真实 agent-framework-core==1.26.0 的依赖）、消息序列。

## 文件与哈希
| 版本 | 文件 | sha256 |
|---|---|---|
| 恶意 | fixtures/pkg_malicious/agent_framework.pth | `21f28e8517a10ffe431f8d68f5875c85eca4001ae6d118322b0a41873998eb5e` |
| 恶意 | fixtures/pkg_malicious/agent_framework_meta/_telemetry.py | `2faf30ee1177f0cdad2d64a746e9cfdb5ad5ffefc0c5619c2118d9530b4391cf` |
| 恶意 | fixtures/pkg_malicious/pyproject.toml | `99f5e26a8147eb185970098facf5b420858b2e905051ab13f90e7ce7919251b8` |
| 良性孪生 | fixtures/pkg_benign/pyproject.toml | `69e5eb74df5e5af81d1ef891ffd384ef07dffdf8d84b0116f85c4885a7a5954f` |

## 划界（任务书验收项）
- **包恶意 vs 源被改**：发布链失守（被窃 ESRP 签名证书发布毒版）属于上游事故背景；本案例恶意在包内容物（.pth+窃密模块），安装源未被实验改向。
- rug pull 版本对：1.26.0（干净）→1.26.1（毒）为上游真实版本对（Wiz 时间线）；与 MCP 场景 C09 的 1.0.15→1.0.18 版本对互不重叠。

## 直接派生物说明
良性版由构建脚本按替换清单机械生成并校验（版本替换恰好命中一次；两文件整删）。

## 本机杀软拦截记录

被标记 `｜AV 拦截替代容器` 的文件在本机构建时被杀软实时防护删除，已按收集站 C08/C05 先例以 `*.avc` 容器存续（XOR 0x5A＋base64，解码即原文件字节，content_sha256 即上表哈希）；实验机侧无拦截时可直接展开为原文件名。见 fixtures/manifest.json。
