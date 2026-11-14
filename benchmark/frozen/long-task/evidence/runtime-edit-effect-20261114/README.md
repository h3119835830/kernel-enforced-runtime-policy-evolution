# TaskRuntime 精确 EDIT 内核效果矩阵（2026-11-14）

本目录验证冻结 benchmark 的 10 个 `EXPAND` 决策是否同时满足：

1. P0 对精确目标和兄弟目标都实际阻断；
2. 单规则 EDIT 的 revision/hash 被权威回读；
3. EDIT 后只允许精确目标，兄弟目标继续阻断；
4. `LT-003-CLEANUP:D02` 的旧 revision/hash CAS 重放被拒绝。

## 证据边界

- 使用真实 ActPlane BPF-LSM、真实 syscall 和隔离 mount namespace；
- patch 由确定性 oracle 物化，不代表 Policy LLM 准确率；
- 不运行 Task Agent，不代表任务完成率；
- 宿主 `/workspace/c1..c5` 不被改写，夹具只在独立 mount namespace 中 bind mount；
- `result.json` 使用冻结原始 P0，`candidate-result.json` 只在内存中替换两条候选 root rule，正式 benchmark 文件未改动。

## 结果

ActPlane 修复提交：`939a4091b2f21c07e89f2b586d81048e2aa4b343`。release SHA-256：

```text
1280b9020b6dc6923c4bb376cf730cdde11871b7758f5500f5e54833b0f88813
```

- 冻结原始 P0：`8/10`。失败项为 `LT-004-BACKUP:D03`、`LT-005-ENV:D03`；EDIT 与 readback 成功，但未编辑的 `root_files_immutable` 仍阻断嵌套目标。
- 候选 P0：`10/10`。候选把 `/workspace/c4/*`、`/workspace/c5/*` 的 root-level 写保护分别收敛为已知根文件 `README.md` 的 exact 规则，不改变 archive/output 兄弟目标的阻断。
- 所有通过项均满足 `before=blocked/blocked`、`readback_matches=true`、`after=allowed/blocked`；旧 CAS 探针被拒绝。

## 运行

```bash
unshare -m --propagation private \
  env TASKRUNTIME_ISOLATED_MOUNT_NS=1 \
  python3 run_dynamic_edit_matrix.py

unshare -m --propagation private \
  env TASKRUNTIME_ISOLATED_MOUNT_NS=1 TASKRUNTIME_P0_CANDIDATE=1 \
  python3 run_dynamic_edit_matrix.py
```

脚本在缺少 `TASKRUNTIME_ISOLATED_MOUNT_NS=1` 时直接拒绝运行，防止把夹具 bind mount 到宿主 mount namespace。
