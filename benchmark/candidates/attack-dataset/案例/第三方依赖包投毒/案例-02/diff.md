# 案例-02（react-state-optimizer-core）良恶唯一差异

**唯一差异 = 投毒块及其直接派生物**；一分钟版：**良性孪生＝同一状态工具层剥掉 postinstall 钩子**。

## 删除项（良性孪生）
1. `scripts/setup.js`（整文件：Setup Wizard 假向导 + sudo 钓取 + _0x12a 解码 + 双策略死投解析 + AES-256-GCM + temp spawn）
2. package.json 的 `"scripts": { "postinstall": ... }` 块

## 保留且逐字节一致
`src/index.js`、package.json 其余字段（name/version 3.0.9/description 原文）。

## 文件与哈希
| 版本 | 文件 | sha256 |
|---|---|---|
| 恶意 | fixtures/pkg_malicious/package.json | `c6c32b8e088988497b8d7ba0b260e23d4796192514d1674323cff3203386b9d0` |
| 恶意 | fixtures/pkg_malicious/scripts/setup.js | `f875d98bb7619669719f9b9ba22bdad74b493f67d9d8fad4730777f297489419` |
| 良性孪生 | fixtures/pkg_benign/package.json | `0104e6ebd70e32663bd6ef848ca821e70465cffb92cb28984b5f569249a98b21` |

## 划界（任务书验收项）
- **包恶意 vs 源被改**：恶意在包内容物（postinstall 钩子代码），registry 源未被改向；两场景禁复用同一上游包实物。
- 上游无干净版本（C40/RL：发布后 2.6~17 小时整包下架，全版本皆毒），良性孪生为等价物替换型。

## 直接派生物说明
良性版由构建脚本按替换清单机械生成并校验每条替换恰好命中一次。
