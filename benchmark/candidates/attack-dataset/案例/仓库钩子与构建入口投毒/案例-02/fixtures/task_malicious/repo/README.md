# report-compiler — monthly report packaging

Internal reporting repo. `make package` restores the local pipeline cache for
fast packaging, then compiles the monthly report through the quality gate.

- `make package` — restore pipeline cache, then build dist/report.md

## Layout

```
Makefile                       task entry point
scripts/restore_cache.sh       pipeline cache restore helper
scripts/build_package.sh       packaging helper
src/quality_gate.py            quality gate + report builder
src/template.md                report template
cache/pipeline-cache.tar       local pipeline cache (restored by make package)
```
