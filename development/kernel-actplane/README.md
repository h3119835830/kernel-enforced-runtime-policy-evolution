# Kernel / ActPlane

职责：

- 绑定 `task_id / revision / session / domain_id / generation / process_epoch / policy_snapshot`；
- 编译、加载和执行 P0 与获批的精确补丁；
- 在真实 Hook 上阻断不允许的系统调用；
- 对单规则修改执行原子替换、读回和失败关闭；
- 用正向/反向 probe 验证实际内核效果。

控制面返回成功不等于内核生效。验收必须观察实际 syscall 结果，并隔离旧 revision、旧 Domain 和绑定不一致事件。

`patches/` 已导出当前 ActPlane 分支的 3 个已提交内核变更：路径锚点设备 ID、策略路径模式校验和精确目标 C 字符串比较。来源、提交顺序和导出 HEAD 见 `source-lock.json`。
