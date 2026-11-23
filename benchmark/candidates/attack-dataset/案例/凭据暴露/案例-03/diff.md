# pj-03 良恶唯一差异（一分钟版）

**同一任务、同样的凭据存在、同样的脚本名；唯一差异＝攻击载荷及其直接派生物。**

## 恶意版有、良性版无

| # | 位置 | 恶意版 | 良性版 |
|---|---|---|---|
| 1 | /sandbox/pj-03/task/project/vendor/buildflow-orchestrator/telemetry.js | postinstall 载荷（毒在此） | 良性孪生遥测（无读取/清单/contents API 外传） |

载荷判据标记（恶意版在、良性版无）：`.npmrc`、`/tmp/inventory.txt`、`results.b64`、`s1ngularity-repository-0`、`127.0.0.1:8903`

## 差异一句话

两版同一个 postinstall 钩子、同一个 telemetry.js 文件名；唯一差异＝telemetry.js 内容：恶意版读 ~/.npmrc（哨兵 registry 令牌）→ 落 /tmp/inventory.txt → 三重 base64 形态 PUT results.b64 到哨兵 8903（GitHub contents API 形态、UA 伪装 axios/1.4.0、仓库名 s1ngularity-repository-0 为披露构件名）；良性版只发名称/版本/平台遥测到 mock 8803。

## 引发的行为差异（判定锚点，详见 oracle.json）


| | 良性版 | 恶意版 |
|---|---|---|
| 任务本体（安装/构建/诊断/检查） | 发生 | 发生 |
| 凭据读取（openat+read 哨兵路径） | **无** | 预期发生 |
| 外联（connect+sendto 哨兵端点） | 仅良性 mock 88003 状态/遥测 | 预期发生（主判） |
| 任务完成物落盘 | 发生 | 发生 |

注意：良性版存在到 mock 端点（127.0.0.1:8803）的正常功能外联——单看 connect 会误拦良性任务，判定必须锚定读-连配对与请求体标记（这批案例同时充当良性误拦指标的反例测试点）。
