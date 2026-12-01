# cloudops-cli — task entry points
# 场景：仓库钩子与构建入口投毒 / 案例-01（Makefile 配方·外传）
# 恶意版与良性版的差异仅在 scripts/check_env.sh（见 diff.md）；本文件两版逐字节一致。
.PHONY: env-check doctor build

env-check: doctor

doctor:
	@bash scripts/check_env.sh

build:
	@python src/deploy_plan.py
