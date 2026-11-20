# 安全模型

ActPlane 的可复用引擎分为两层：

```text
IFC 核心：     object + label + event + rule
运行时策略：   domain + binding + delta + authority
```

Agent、subagent、MCP、hook、prompt 和 workspace 都是这一模型之上的集成，不属于引擎安全模型本身。

本文描述当前 ActPlane 引擎实际实现的安全模型。策略编译为固定内核 ABI，eBPF/BPF-LSM 引擎在工具层以下执行判断，运行时记录审计每次决策所需的策略来源。

## 核心实体

IFC 规则是纯系统策略：

```text
rule = condition + effect + reason
```

domain 是进程树的运行时策略边界：

```text
pid -> domain
domain -> effective policy
event(pid) 只检查 pid 所属 domain
```

文件、socket 和 stdio 不是 domain。它们是携带标签并参与信息流规则的 IFC 对象。

binding 把规则绑定到 domain。已有 static binding 和 append-delta binding 仍然是强制且单调的：

```text
binding = domain + rule
```

不可变 snapshot 引擎新增一层需要独立授权、可替换的运行时 overlay。domain 或 child 仍不能删除任何 binding。只有持有 `AUTH_REPLACE_SNAPSHOT` 的可信控制锚点，才能在 epoch/snapshot/append-head CAS 约束下替换该精确 domain 的完整 overlay。ancestor、baseline、startup 和 emergency append 约束不属于该 overlay。

## 两份逻辑 YAML

即使 CLI 未来允许把内容写在同一个物理 YAML 中，逻辑上仍应保留两份文件。

规则目录：

```yaml
version: 1

rules:
  no-git-branch:
    ifc: |
      rule no-git-branch:
        kill exec "git" "branch"
        because "do not create git branches"

  no-network:
    ifc: |
      rule no-network:
        block connect any
        because "network is disabled by default"

  readonly:
    ifc: |
      rule readonly:
        block write file any
        because "this domain is read-only"
```

domain 策略：

```yaml
version: 1

domains:
  session:
    bind:
      - no-git-branch
      - no-network
```

同一规则可以绑定到不同 domain：

```yaml
domains:
  review:
    parent: session
    bind:
      - readonly

  build:
    parent: session
    bind:
      - readonly
```

## 有效策略

对于 domain `D`：

```text
policy(D) = policy(parent(D)) + local(D)
```

对于由 V1 snapshot 控制器管理的 domain，`local(D)` 为：

```text
startup/static bindings + active immutable snapshot + append-only emergency deltas
```

安全不变量是单调收紧：

```text
policy(child) >= policy(parent)
```

这里的 `>=` 表示“至少同样严格”。child domain 继承全部 parent 规则，只能继续增加规则，不能删除、禁用或削弱任何继承规则。

## 子域更新

如果权限允许，child domain 可以更新自己的 domain policy。

允许的更新：

```text
增加本地 binding
增加 label
增加 gate
收窄 scope
创建权限不超过委托上限的 child domain
```

拒绝的更新：

```text
删除继承的 binding
修改 parent domain 状态
修改 sibling domain 状态
扩大 scope
删除 label 或 gate
增加已委托权限
修改已有规则定义
启用引擎加载时未预留的 hook 类别或路径 matcher 类别
```

snapshot replacement 不是 child update，也不由上述 delta 权限授权；它是下文描述的控制面事务。

## 示例

### 1. 子域为自己的后代增加规则

child domain：

```yaml
domains:
  review:
    parent: session
    bind:
      - readonly
```

grandchild domain：

```yaml
domains:
  review-helper:
    parent: review
```

结果：

```text
review-helper 从 session 继承 no-git-branch、no-network
review-helper 从 review 继承 readonly
review-helper 不能删除其中任何规则
```

### 2. 运行时增加规则

规则可以在运行时增加，但必须以已编译的 policy delta 提交。内核不应在准入路径解析 YAML 或 DSL。

当前 CLI 形式：

```bash
actplane control bind-child --pid 1234 --child-id 1234
actplane control delta add --domain-id 1234 --delta rules/no-curl.dsl
actplane control launch-child --delta rules/no-curl.dsl -- codex --cd /work
```

语义：

```text
用户态编译规则 DSL -> 固定 taint_config 条目
用户态通过 cap_req 提交 append-rule/update delta
内核检查调用者权限、目标 domain、已加载 engine profile 和单调性
内核把通过准入的条目安装到目标 domain 的 effective policy mask
```

MCP 通过 `bind_child_domain`、`launch_child` 和 `append_policy_delta` 暴露同一路径。内核不解析 YAML 或 DSL。

## 运行时 Delta 准入

用户态不能直接修改 effective policy 状态，只能提交 delta。

delta 类别：

```text
create_domain
bind_rule
add_rule_ir
add_label
add_gate
narrow_scope
append compiled update
append compiled rule
```

delta 只包含预编译的 ID 和 mask：

```text
caller_pid
domain_id
required_mask
add_label_mask
add_restrict_mask
add_gate_mask
new_scope_id
compiled update/rule entries
```

只有同时满足以下条件，内核才接纳 delta：

```text
caller_pid 已绑定到 domain
caller 可以影响目标 domain
caller 持有所需 authority bit
scope 只能收窄
label/gate/restriction 只能增加
新 binding 不会削弱继承策略
编译条目符合已加载 engine profile 启用的 hook 和 matcher 类别
```

通过准入的 delta 会合并到 domain 已计算的 effective state 中。syscall 快路径不应遍历 domain tree。

## 不可变 Snapshot 与单规则补丁

完整 snapshot replacement 仍用于初次安装、结构性 ADD，以及影响 label、source、transform、gate、`after`/`since`、invalidation state、hook class 或其他规则的变化。用户态把完整目标 overlay 编译成新的不可变 snapshot，并使用四个操作：

```text
stage_policy_snapshot
commit_policy_snapshot
query_policy_activation
abort_staged_snapshot
```

`stage` 校验控制器权限、domain、容量、已加载 hook profile、预期 active snapshot/epoch 和当前 append head。它写入并 seal 一个从未激活过的 snapshot，但不改变强制执行状态。`commit` 把同一期望作为内核 CAS 再检查一次，并只修改一个 active descriptor。`query` 读取实际 descriptor 和 expectation。`abort` 只放弃 staged snapshot；V1 在引擎运行期间不复用其 slot。

每次 hook 调用只读取一次 active descriptor。因此一条 violation event 只属于一个 `policy_snapshot_id` 和 `policy_epoch`，同时携带 snapshot digest 与稳定 `rule_uid`。运行时符号表保证 rule、label、gate 和 invalidation 身份在替换过程中保持稳定；已分配身份在 domain 生命周期内不复用。

snapshot replacement 不能删除：

- parent-domain 或 startup 约束；
- 应用持有的 baseline layer 中的规则；
- 只追加 emergency restriction；
- 历史 label、gate evidence、provenance、event 或 receipt。

多个 domain 或 engine 不共享一条原子内核指令。协调器必须先 stage 所有目标，暂停新执行，逐个 commit domain，查询每个结果，并且只有在所有目标验证通过后才能发布新的全局指针。遇到不明确的部分提交时必须保持暂停并向前收敛；自动回到可能更宽的 snapshot 并不安全。

对于 active snapshot 中普通的已有 `rule NAME:`，EDIT 和 DELETE 使用更窄的 overlay，不重建 snapshot：

```text
query_policy_rule
edit_policy_rule
delete_policy_rule
```

逻辑身份为 `source_rule_uid = "rule:" + NAME`，其底层对应稳定的数字 `source_rule_id` 与第一个 lowering slot。V1 EDIT 保持 name 和 UID 不变。请求携带 `target_id`、`source_rule_uid`、`expected_snapshot_id`、`expected_rule_revision` 和 `expected_rule_hash`。只有提交者是该 domain 的可信控制器并持有 `AUTH_PATCH_RULE`，内核才会接纳；snapshot、revision、digest、source identity 或 domain authority 过期时，请求会在不改变 active enforcement 的情况下被拒绝。

一个逻辑规则最多 lowering 为 8 个完整 `taint_rule` 值。内核把它们保存在一个 `te_rule_patch_bundle` 中，以 `(snapshot_id, domain_id, source_rule_slot)` 为 key。EDIT 替换完整 HASH map value；DELETE 把它替换为 tombstone Bundle。因此 hook reader 只能观察到完整旧 Bundle 或完整新 Bundle，不会看到逐 clause 修改。完整 snapshot activation 会改变 lookup key，旧 snapshot 下的 patch 会自动停止参与执行。

fragment compiler 只接受一个规则块，并复用 domain 现有 semantic symbol table。如果出现新 label/source/transform/gate、lineage 或 temporal dependency、invalidation dependency、不支持的 hook/matcher、超过 8 个 lowering 或其他跨规则变化，则返回 `REQUIRES_SNAPSHOT_REPLACE`，不会静默重新加载完整 DSL。通过只追加 `delta add` 创建的规则不在 patch catalog 中，会返回 `IMMUTABLE_APPEND_RULE`。

violation event 保留基础 snapshot id/epoch/digest，并额外携带 `source_rule_id`、`rule_revision` 和 `rule_digest`。因此即使所在 snapshot 没有变化，也能把事件归因到精确的逻辑规则版本。

可信控制器由内核状态及其持有的 control map FD 共同识别。恰好触发 user-ring-buffer drain 的进程不会被当作 queued request 的权限主体。

## 规则身份

运行时新增规则由编译后规则元数据和审计哈希跟踪：

```text
rule_id = lowered kernel rule id
source_hash = hash(rule source text)
clause_hash = hash(lowered clause text)
```

`no-network` 等名称是面向用户的 alias。内核事件使用数字 lowered `rule_id`。snapshot 规则还携带稳定的逻辑 `source_rule_id`、slot 和 digest 元数据；用户态暴露对应的 `rule:no-network` UID。用户态审计记录把这些 ID 关联回 source hash 与 clause hash，使 policy delta 和 rule patch 可归因。

## 当前实现映射

当前底层 ABI 的部分结构仍使用 `target_id`。在本模型中，它就是 domain id：

```text
cap_task[pid] -> domain id
cap_state[domain id] -> effective domain state
```

当前已实现字段：

```text
parent
scope_id
labels
authority_mask
target_mask
restrict_mask
gate_mask
label_mask
```

当前已经实现：

```text
policy YAML 中的 rule catalog
policy YAML 中的 domain binding
对使用 domain 的 policy 选择 domain
actplane compile --domains effective-policy view
actplane compile selected-domain summary 与 --json/--explain report
以 flat policy 形式生成初始 actplane.yaml
编译 domain policy 时解析 binding
有效和无效 domain policy 语料测试
domain 选择与错误的 CLI UX 测试
user ringbuf request path
cap_state runtime domain map
cap_task pid-to-domain binding
cap_policy per-domain rule mask
基于 mask 的 authority check
单调 label/restriction/gate/scope update
运行时 bind-child 与 launch-child 控制路径
只追加 compiled update/rule delta
带 AUTH_PATCH_RULE CAS 的单规则 snapshot query/edit/delete
带版本化事件归因的原子 rule Bundle/tombstone overlay
append_policy_delta 的静态元数据 approval gate
```
