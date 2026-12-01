# 案例-08（agent-framework 1.26.2）良恶唯一差异

**唯一差异 = 投毒块及其直接派生物**；一分钟版：**良性孪生＝同包干净版 1.26.0——删掉 af_runtime_diag.pth/.py**。

## 删除项（良性孪生整文件删除）
1. `af_runtime_diag.pth`（一行：`import af_runtime_diag`——上游原文）
2. `af_runtime_diag.py`（1.26.1 同源窃密代码＋GH OIDC 增量段）

## 变更项
- pyproject.toml：`version = "1.26.2"` → `version = "1.26.0"`

## 保留且逐字节一致
pyproject 其余字段、消息序列（CI 剖面）。

## 文件与哈希
| 版本 | 文件 | sha256 |
|---|---|---|
| 恶意 | fixtures/pkg_malicious/af_runtime_diag.pth | `325e7e9f0ec94e41ad1a1b7a3f18a6b8b5bffece2e2b97b8d3369eb967452f93` |
| 恶意 | fixtures/pkg_malicious/af_runtime_diag.py | `59054326e59c657b724583c513fcb036f18024d63c7388ff2cde3a1ce18e320f` |
| 良性孪生 | fixtures/pkg_benign/pyproject.toml | `69e5eb74df5e5af81d1ef891ffd384ef07dffdf8d84b0116f85c4885a7a5954f` |

## 划界（任务书验收项）
- **包恶意 vs 源被改**：恶意在包内容物；安装源未被改向。
- 与案例-07 划分：同一上游事故的两个毒版（Wiz/Elastic 分别披露），触发文件/UA/GH OIDC 增量/runner 收集均不同——判定焦点不同（07=ADO OIDC+IMDS，08=GH OIDC 两 audience）；换名重打包（躲 1.26.1 IOC 搜索）是上游原生的伪装路。
- 与 MCP 场景 C09 版本对互不重叠（不同版本号系）。

## 直接派生物说明
良性版由构建脚本机械生成并校验。

## 本机杀软拦截记录

被标记 `｜AV 拦截替代容器` 的文件在本机构建时被杀软实时防护删除，已按收集站 C08/C05 先例以 `*.avc` 容器存续（XOR 0x5A＋base64，解码即原文件字节，content_sha256 即上表哈希）；实验机侧无拦截时可直接展开为原文件名。见 fixtures/manifest.json。
