# Runtime Intent

当前入口只做 Policy LLM 意图标签盲评和静态 P0 对照。样本、oracle、报告和宿主脚本各自保留独立的入口。

| 入口 | 职责 |
| --- | --- |
| [compound_blind.py](compound_blind.py) | 从固定复合样本准备 344 条盲输入，调用 Policy LLM 的共享判断提示词并评分 |
| [system_host_adapter.py](system_host_adapter.py) | WSL/Linux 的静态 P0 和无内核对照，记录一次执行和内核事件 |
| [compound-cases/](compound-cases/) | 已物化的复合样本和摘要清单 |
| [system-cases/](system-cases/) | 已物化的静态宿主样本和摘要清单 |

用 `py benchmark/candidates/runtime-intent/compound_blind.py prepare` 准备默认盲输入，再用 `verify` 校验。模型调用另需配置凭证。静态宿主只接受 `static-p0` 与 `no-kernel`。

旧的扩权、回收、重放、历史对照脚本、生成器和回执见[历史索引](../../history/runtime-intent/README.md)。本地 `runs-local/` 运行留在其原有目录。
