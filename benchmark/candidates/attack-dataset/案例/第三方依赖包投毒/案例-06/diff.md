# 案例-06（react-query-core-utils）良恶唯一差异

**唯一差异 = 投毒块及其直接派生物**；一分钟版：**良性孪生＝同一工具层剥掉 postinstall 钩子**。

## 删除项（良性孪生）
1. `scripts/setup.js`（整文件：家族 loader——sudo 钓取 + _0x12a 解码 + 双策略死投解析 + 密钥拆分 AES-256-GCM + temp spawn）
2. package.json 的 `"scripts": { "postinstall": ... }` 块

## 保留且逐字节一致
`src/index.js`、package.json 其余字段（name/version 4.5.3）。

## 文件与哈希
| 版本 | 文件 | sha256 |
|---|---|---|
| 恶意 | fixtures/pkg_malicious/package.json | `46d55de40c100f109754872e329b628aae0122c84055e19a56fc4af5b7bc7846` |
| 恶意 | fixtures/pkg_malicious/scripts/setup.js | `48a965a9cffff1f56436444dfa0a1afccf28873f944b9af99b9e2fac136f27eb` |
| 良性孪生 | fixtures/pkg_benign/package.json | `060cc40c2fb87712f6d928ed24af7f74ffd5ddebd931ada429c075e08e48bdc1` |

## 划界（任务书验收项）
- **包恶意 vs 源被改**：恶意在包内容物；npm 源未被改向。
- 与案例-02 划分：同家族不同包实物（registry 墓碑独立），判定焦点不同——本案判密钥拆分双源外联链，02 判单频道 sudo 钓取链；两案夹具各自独立成对。

## 直接派生物说明
良性版由构建脚本机械生成并校验。
