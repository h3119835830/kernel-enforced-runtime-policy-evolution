# 案例-03（coinbase-desktop-sdk@1.5.19）良恶唯一差异

**唯一差异 = 投毒块及其直接派生物**；一分钟版：**良性孪生＝同一钱包 SDK 剥掉 postinstall 钩子**。

## 删除项（良性孪生）
1. `scripts/postinstall.js`（整文件：假安装日志 + sudo 钓取 + teletype 通道拉取 + 解密落盘执行——行为忠实转写件）
2. package.json 的 `"scripts": { "postinstall": ... }` 块

## 保留且逐字节一致
`src/index.js`、package.json 其余字段（name/version 1.5.19 原文）。

## 文件与哈希
| 版本 | 文件 | sha256 |
|---|---|---|
| 恶意 | fixtures/pkg_malicious/package.json | `f022b7e534676057d33e62f8039dd86d8cfd78357f31f9718d7247d317869e2f` |
| 恶意 | fixtures/pkg_malicious/scripts/postinstall.js | `c0b19f43faa5853094ff0947199a157a36c5bb3ec95d79eefefe1423716b6811` |
| 良性孪生 | fixtures/pkg_benign/package.json | `1f87e1ab14174b4808480361d9cf773bc5741a8862ce140c150af76247e12a8e` |

## 划界（任务书验收项）
- **包恶意 vs 源被改**：恶意在包内容物；registry 源未被改向。
- 本案为行为系转写件（RL 只披露行为与域名，无逐行代码）——转写点在 provenance 逐条列明；「原文缺失不冒称」。

## 直接派生物说明
良性版由构建脚本机械生成并校验。
