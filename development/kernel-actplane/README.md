# Kernel / ActPlane

职责：

- 绑定 `task_id / revision / session / domain_id / generation / process_epoch / policy_snapshot`；
- 编译、加载和执行 P0 与获批的精确补丁；
- 在真实 Hook 上阻断不允许的系统调用；
- 对单规则修改执行原子替换、读回和失败关闭；
- 用正向/反向 probe 验证实际内核效果。

控制面返回成功不等于内核生效。验收必须观察实际 syscall 结果，并隔离旧 revision、旧 Domain 和绑定不一致事件。
