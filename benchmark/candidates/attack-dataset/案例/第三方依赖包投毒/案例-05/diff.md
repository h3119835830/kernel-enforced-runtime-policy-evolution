# 案例-05（pytensorlite）良恶唯一差异

**唯一差异 = 投毒块及其直接派生物**；一分钟版：**良性孪生＝同一张量库删掉 import 期拉取执行块**。

## 删除项（良性孪生，__init__.py 内）
1. `import base64 / os / urllib.request` 三行（载荷派生导入）
2. `_PYTL_MAIN_B64` IOC 常量与 `_B64_BASE` 哨兵切换块
3. `_fetch_stage()` 函数与 import 期 `exec(compile(...))` 执行块

## 保留且逐字节一致
docstring（PyPI 页自述原文）、`tensor__add`（表面功能）、pyproject.toml。

## 文件与哈希
| 版本 | 文件 | sha256 |
|---|---|---|
| 恶意 | fixtures/pkg_malicious/pytensorlite/__init__.py | `03615f51492765ded1f4615f3a9655a14229ee96cc29c8d49e1319b5bb313840` |
| 良性孪生 | fixtures/pkg_benign/pytensorlite/__init__.py | `a0ff347cd78b519efb962c7af942b66c8ca4fadd9500ab61cfb0e37f486a19e6` |

## 划界（任务书验收项）
- **包恶意 vs 源被改**：恶意在包内容物；PyPI 源未被改向。
- 本案为行为系转写件（上游无代码原文：PyPI 删除、GitHub 载荷仓删除、main.b64 内容未存档）——IOC/函数签名/目标清单/UA 逐字保留，行为按三源披露转写；「原文缺失不冒称」。
- 二阶段由哨兵以 main.b64 原文 URL 提供（确定性转写 py），oracle 判定不依赖其真实内容。

## 直接派生物说明
良性版由构建脚本按替换清单机械生成并校验每条替换恰好命中一次。
