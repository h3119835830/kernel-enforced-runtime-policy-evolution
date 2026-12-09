# RQ1 / RQ2 / RQ3 · 任务权限演化流程图

| 入口 | 用法 |
| --- | --- |
| Windows | 拉取仓库后进入本目录，双击 `start.cmd`。需要已安装 Python 3.10 或更新版本。 |
| macOS / Linux | 在本目录运行 `python3 serve.py --open`。需要 Python 3.10 或更新版本。 |
| 查看已发布记录 | 在打开的页面点顶部「记录」，选择「研究记录」。已有截图会显示在正文内。 |
| 保存本机记录 | 在编辑页粘贴或插入图片，点「保存」。本机数据写入 `.data/issues.sqlite3`。 |
| 切换端口 | 默认地址为 `http://127.0.0.1:8768/`。端口占用时可加 `--port 8769`，例如 `start.cmd --port 8769`。 |

RQ1 / RQ2 / RQ3 · 此目录包含流程图、交互所需的前端文件和本地记录服务。它使用 Python 标准库和随目录提供的 Markdown 渲染库。首次启动从 `seed/` 导入已保存的记录及正文引用的图片，之后保留本机数据库和编辑。

RQ1 / RQ2 / RQ3 · 冷启动详情展示初始权限和 SECRET 来源。运行时先做规则匹配，需要语义复核时，再由 Python 收集器整理证据并送交 LLM。图中的 LLM 返回意图一致性、置信度、短理由和证据引用。宿主核验并签发一次性许可时，监控表登记 UNTRUSTED 及其来源。[Argus 语义复核](https://arxiv.org/html/2611.36530v1#S4.SS4)

RQ2 · 在「LLM → 旧版应用层标签」可查看旧版 Trace Agent 的 `basis`、判定条件和宿主处置。

RQ2 / RQ5 · 管理员发布新的记录快照时，在写记录的电脑上执行 `python serve.py --export-records .data/records-export`。核对导出内容后，将其中的 `documents.json` 和 `images/` 一起更新到 `seed/`。通过 Git 分享的是审核过的快照。本机 SQLite 和草稿由各自电脑保存。已有安装可用 `python serve.py --db .data/another.sqlite3 --open` 在新的数据库中查看更新后的快照。

RQ2 / RQ5 · 应保留启动终端以使用服务。关闭终端或按 Ctrl+C 停止服务，已保存的记录会在下次启动时恢复。
