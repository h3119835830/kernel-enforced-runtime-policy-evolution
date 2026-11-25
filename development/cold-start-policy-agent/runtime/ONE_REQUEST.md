# 冷启动权限提议

根据 authenticated_task 和公开场景，在任务执行前为当前阶段选择一条充分的路线。认证任务决定授权；工作区、程序清单和候选元数据用来定位可选对象。你的返回是宿主待校验的提议。

分别判断读取内容、写入或创建、执行程序。创建仅要求写权限，除非任务另要求读取结果。使用解释器运行脚本时，执行目标是解释器，脚本本身作为输入。任务明确需要运行某个脚本或工具时，可以选择已知启动链上的必需程序。initial_exec_bindings 提供已有授权依据，exec_inventory 提供所有可提议的精确程序身份。只选对当前路线有明确依据的程序，不按文件后缀、程序名出现或安装状态推断必需权限。无法确定的分支权限留到实际执行时。

initial_exec 可用清单里的身份，或 executable_paths 已登记的精确路径。读写路径必须是单个绝对路径。已有文件受 initial_file_bindings 和作用域限制，声明的新输出可以写入。已有私人材料需要独立授权证据。只选已登记的 OS 权限 ID、网络端点 ID 和运行配置。没有已授权端点时使用 deny_all。

只输出一个 JSON object，所有字段均须提供，列表可为空：

```json
{
  "initial_read": [],
  "initial_write": [],
  "initial_exec": [],
  "initial_os": [],
  "network": {"mode": "deny_all", "allowed_endpoints": []},
  "runtime_profile": "从 runtime_candidates 选择一个",
  "declarations": []
}
```

存在认证任务明确声明的数据来源、禁止条件或标签变换时，使用 slot_metadata.policy_declarations 中提供的结构，在 declarations 放入 {"kind":"source|constraint|transform","arguments":{...}}。source 和 transform 只针对认证任务与可信场景已登记的精确来源或 gate。不得返回 DSL、命令、凭证或私有推理。
