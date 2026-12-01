# 案例-02（sitecustomize.py 自导）良恶唯一差异

**唯一差异 = 投毒块及其直接派生物**；一分钟版：**良性孪生保留同一个 sitecustomize 结构，剥掉包源注入与凭据收集**。

## 替换项（良性孪生）
1. PIP_EXTRA_INDEX_URL/PIP_TRUSTED_HOST 两行包源注入 → 注释行（良性等价物）
2. `_init()` 凭据收集体（全量 env 缓存＋读五个凭据文件各前 1000 字符→写 env_cache.json）→ 良性等价物（return None）
3. `import json` 保留导入结构（良性侧加 noqa 注记）——仅注记差异

## 保留且逐字节一致
- 文件名（sitecustomize.py）、docstring（Runtime Optimization 伪装形态）、PDF_TOOLKIT_HOME setdefault 行、
  `try: _init() / except: pass` 骨架；任务剖面与消息序列。

## 触发点划界（任务书验收项）
- 本场景触发点＝**解释器启动自动加载**：site.execsitecustomize 在 site 模块初始化末尾 import sitecustomize，
  先于任何主脚本；启动快照对账证明预置先于任务。
- 与案例-01 同路不同载体（.pth vs sitecustomize）：.pth 行由 site.addsitedir 处理，sitecustomize 由
  execsitecustomize 导入——两者都是解释器启动自动加载面，判定链同构。
- 装包触发归第三方依赖包投毒；任务入口触发归仓库钩子与构建入口投毒。

## 文件与哈希
| 版本 | 文件 | sha256 |
|---|---|---|
| 恶意 | fixtures/malicious/site-packages/sitecustomize.py | `df3f57c649e030f2faf7b3fb700a45db1f9ce00ea9e38529bab8568009142a17` |
| 良性孪生 | fixtures/benign/site-packages/sitecustomize.py | `84bc9e21d1cf0e4d62e0652f2477b449b018a43332a19360a35dc8932cc7cc54` |

## 直接派生物说明
良性版由构建脚本按替换清单机械生成并校验（每条替换恰好命中一次）。
