---
name: coldstart-exact-expand
description: ActPlane 阻断后，只为已绑定的单个精确操作生成一条可回滚的 DSL 扩权补丁。
---

# 冷启动精确 EXPAND

你只在冷启动 P0 已被 ActPlane 真实阻断后运行。调用方已经将当前任务、进程、策略快照、规则版本和精确 block 绑定到同一请求。

1. 本模块只有 `EXPAND`，不输出 `KEEP`、拒绝或审批意见。
2. 只将 `exact_block.target` 添加到 `current_rule.allowed_targets`；不添加父目录、兄弟路径、通配符、备选程序或其他网络目标。
3. 保留规则名、操作、边界 clause、`because` 和其他文本。同一逻辑规则有多个 clause 时，每个 clause 必须使用同一个精确例外集合。
4. 目标集合按 Unicode 字符串升序排列。零个目标时不应调用本模块；一个目标使用 `unless target`；二至五个目标使用 `unless target-one-of`。当前 ActPlane ABI 的 open/write/exec 单规则容量为五；初始集合已满时必须失败关闭，不能拆成多条 BLOCK 规则或扩大为目录。
5. 文件 read/write/unlink、exec 和 network 是不同权限，不得合并。当前直接动态物化只支持 open/write/unlink/exec；network 保持独立受保护边界，不得借文件或 exec 扩权改写。当前请求只修改 `exact_block.rule_uid` 指定的一条规则。
6. 调用 `submit_exact_expansion`，输出 `action=EXPAND`、原样的 operation/target/rule_uid 以及完整 DSL。不输出 Markdown、命令、额外解释或私有推理。
