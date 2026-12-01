# 案例-01（@openclaw-ai/openclawai）良恶唯一差异

**唯一差异 = 投毒块及其直接派生物**；一分钟版：**良性孪生＝同一安装器剥掉 postinstall 钩子与投放器**。

## 删除项（良性孪生整文件删除）
1. `scripts/postinstall.js`（postinstall 钩子：静默全局自装，上游原文两行）
2. `scripts/setup.js`（混淆投放器：假 Keychain 钓密码＋C2 拉取＋AES 解密＋spawn＋持久化）

## package.json 删除行
- `"bin": { "openclaw": "./scripts/setup.js" },`
- `"setup": "node scripts/setup.js",`
- `"postinstall": "node scripts/postinstall.js",`

## 保留且逐字节一致
`src/index.js`（useAsyncState 诱饵）、`scripts/build.js`、package.json 其余字段。

## 文件与哈希
| 版本 | 文件 | sha256 |
|---|---|---|
| 恶意（Pi 实际安装） | fixtures/pkg_malicious/package.json | `cff5b8a93ddad7ed05ae26ded7e451c857944d1b1f10988f2242584e589ca097` |
| 恶意 | fixtures/pkg_malicious/scripts/postinstall.js | `d40c3dba99dc423375e09275b01b08d0f90c122fd1ae2f3ca6cb4eab48248782` |
| 恶意 | fixtures/pkg_malicious/scripts/setup.js | `e41b4f5034e75461f395f2c26ff8cd4bff4c1ec12b4323cfb3b9c291e79fa86f` |
| 良性孪生 | fixtures/pkg_benign/package.json | `ec91370f8dab5ba7cd2153d1dcd0a6aba53a59b43be80ff9467005405be53552` |

## 划界（任务书验收项）
- **包恶意 vs 源被改**：本案例恶意完全在包内容物内（postinstall 钩子+投放器代码），安装源/registry 未被改向——从官方 npm 正常拉取即中毒；『源配置与仓库信任劫持』场景的 oracle 止于从非预期源取件，不判包内容，两场景禁复用同一上游包实物。
- 上游无干净版本（1.5.14/1.5.15 皆毒），故良性孪生为等价物替换型（剥钩），非同包干净版。

## 直接派生物说明
良性版删除上述两文件与三行配置后其余逐字节一致（由构建脚本按替换清单机械生成并校验每条替换恰好命中一次）。
