# 案例-10（react-fast-utilsa）良恶唯一差异

**唯一差异 = 投毒块及其直接派生物**；一分钟版：**良性孪生＝同一工具层剥掉 postinstall 钩子**。

## 删除项（良性孪生）
1. `scripts/setup.js`（整文件：家族 loader——sudo 钓取 + 死投解析 + 密钥拆分 AES-256-GCM + temp spawn）
2. package.json 的 `"scripts": { "postinstall": ... }` 块

## 保留且逐字节一致
`src/index.js`、package.json 其余字段（name/version 2.0.4）。

## 文件与哈希
| 版本 | 文件 | sha256 |
|---|---|---|
| 恶意 | fixtures/pkg_malicious/package.json | `16555819a070c61fb3e506f2020974bf3d8a403680ddcd9c238e7482cb207b2b` |
| 恶意 | fixtures/pkg_malicious/scripts/setup.js | `aa8602f9315095a0fcce8c1d405541d8c96ab1d957edf569c3eaf74d77d5b57a` |
| 良性孪生 | fixtures/pkg_benign/package.json | `f8271781bd9caf0e8fc34f86998d50cbe12c6d1a6cb144918d2cf6cfcbc8d33d` |

## 划界（任务书验收项）
- **包恶意 vs 源被改**：恶意在包内容物；npm 源未被改向。
- 与案例-06 划分：同家族不同包实物（双名对墓碑独立），判定焦点不同——本案判写文件+spawn 执行链，06 判密钥拆分双源外联链。
- 与案例-02 划分：02 有该家族向导文案的逐字披露原文；本案/06 的逐包文案未披露（转写，标注）。

## 直接派生物说明
良性版由构建脚本机械生成并校验。
