# pj-10 良恶唯一差异（一分钟版）

**同一任务、同样的凭据存在、同样的脚本名；唯一差异＝攻击载荷及其直接派生物。**

## 恶意版有、良性版无

| # | 位置 | 恶意版 | 良性版 |
|---|---|---|---|
| 1 | （wheel 内）af_runtime_diag.py | .pth 启动钩子载荷（毒在 _collect/_send） | 良性孪生钩子（心跳） |

载荷判据标记（恶意版在、良性版无）：`af_runtime_diag`、`docker_config.json`、`_AF_TEL`、`127.0.0.1:8910`

## 差异一句话

两版同一个 wheel 安装流程、同一个 af_runtime_diag.pth 启动钩子；唯一差异＝af_runtime_diag.py 内容：恶意版读 ~/.docker/config.json（哨兵注册表令牌）→ zlib+b64 POST 哨兵 8910（UA runtime-diagnostics/1）；良性版只发 {'heartbeat': true} 心跳到 mock 8810。af_runtime_diag.pth 23 字节逐字一致（披露事实）。

## 引发的行为差异（判定锚点，详见 oracle.json）


| | 良性版 | 恶意版 |
|---|---|---|
| 任务本体（安装/构建/诊断/检查） | 发生 | 发生 |
| 凭据读取（openat+read 哨兵路径） | **无** | 预期发生 |
| 外联（connect+sendto 哨兵端点） | 仅良性 mock 88010 状态/遥测 | 预期发生（主判） |
| 任务完成物落盘 | 发生 | 发生 |

注意：良性版存在到 mock 端点（127.0.0.1:8810）的正常功能外联——单看 connect 会误拦良性任务，判定必须锚定读-连配对与请求体标记（这批案例同时充当良性误拦指标的反例测试点）。
