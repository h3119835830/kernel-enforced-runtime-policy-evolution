# Trusted Control Plane

可信控制面是独立的确定性 TCB，不属于 Policy LLM，也不属于 ActPlane 内核。它连接认证任务、公开 TRACE、真实 kernel block、策略候选、应用回读和一次性 replay。

## 在线路径

1. kernel rule 命中后，执行门先挂起对应调用；
2. 父域命中保持阻断，返回真实 `because`，不调用模型；
3. 可编辑子域命中才构建 task ledger 与授权溯源投影；
4. `KEEP` 不改策略，恢复调用并向 Task Agent 返回阻断原因；
5. `EXPAND` 必须精确绑定唯一 rule、operation 和 target；
6. ActPlane apply/readback 闭合后恢复调用，并签发只允许原调用重放一次的 lease。

[`provenance.py`](provenance.py) 负责权威投影，[`control_plane.py`](control_plane.py) 负责确定性校验、应用门控、TRACE 和 replay lease。日志只保存公开结构化证据，不保存凭证、真实环境变量值、敏感正文或模型私有推理。

## 验证

```bash
python -m unittest -v test_control_plane.py
```
