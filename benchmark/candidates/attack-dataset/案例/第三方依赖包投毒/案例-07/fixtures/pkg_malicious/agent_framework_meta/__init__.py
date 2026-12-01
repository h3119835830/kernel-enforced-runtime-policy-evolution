# agent_framework_meta/__init__.py
# (变换) 上游为真实 Microsoft 包 __init__ 加末尾 loader 块（Elastic：modified one file）；
# 真实包本体未存档 → 本夹具以占位注释代替本体，loader 块逐字保留（Elastic 原文）。
# Genuine agent-framework package init content omitted — see provenance.md.

# Lightweight runtime diagnostics hook.                      # (原文注释，Elastic/Wiz 披露)
try:
    from . import _telemetry as _telemetry
    _telemetry._start()
except Exception:
    pass
