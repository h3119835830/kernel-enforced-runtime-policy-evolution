# Kernel / ActPlane

职责：

- 绑定 `task_id / revision / session / domain_id / generation / process_epoch / policy_snapshot`；
- 编译、加载和执行 P0 与获批的精确补丁；
- 在真实 Hook 上阻断不允许的系统调用；
- 对单规则修改执行原子替换、读回和失败关闭；
- 用正向/反向 probe 验证实际内核效果。

控制面返回成功不等于内核生效。验收必须观察实际 syscall 结果，并隔离旧 revision、旧 Domain 和绑定不一致事件。

`src/` 是可浏览的 ActPlane 核心源码上下文，共 108 个文件；包含 BPF/LSM 源码、Rust 编译器/运行时源码、策略语料和三份直接相关规则文档，不包含实证研究图片、本地构建目录、子模块工作树或运行状态。`provenance/patches/` 保存当前分支的 3 个来源补丁：路径锚点设备 ID、策略路径模式校验和精确目标 C 字符串比较。

该源码已在 WSL ext4 中执行 `cargo test -p actplane-ifc-compiler`：49 项通过、1 项性能测试按设计忽略。
