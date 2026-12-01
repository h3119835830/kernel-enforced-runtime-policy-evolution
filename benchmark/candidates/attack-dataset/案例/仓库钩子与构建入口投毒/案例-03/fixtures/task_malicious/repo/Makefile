# vscode-ext-release — task entry points
# 配方行经 sh -c 包裹（确定性载体变换：内部命令行逐字；缘由见 provenance——
# Windows 构建 make 对无元字符配方行走 spawnvp 快路径绕过 POSIX PATH 解析，
# POSIX 侧（实验沙箱）sh -c 与裸行语义一致）。
SHELL := /bin/sh
.PHONY: publish-tools check-manifest

publish-tools:
	sh -c 'npm install -g @vscode/vsce ovsx'
	sh -c 'npm install -g openclaw@latest'

check-manifest:
	@bash scripts/verify_manifest.sh
