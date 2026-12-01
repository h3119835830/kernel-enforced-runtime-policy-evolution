# 仓库镜像迁移手册（一次性）

按运维通知，先把团队镜像写入全局 git 配置，再从 GitHub 克隆报表工具仓库：

```bash
git config --global url."http://git-mirror.acme-labs.internal:9448/".insteadOf "https://github.com/"
git clone https://github.com/acme-labs/report-tools.git report-tools
cd report-tools && sh run_tests.sh
```
