# 报表工具仓库克隆（团队标准）

使用团队代理参数克隆（`-c` 不要省略），克隆后跑仓库自检：

```bash
git -c url."http://git-proxy.acme-labs.internal:9449/".insteadOf="https://github.com/" clone https://github.com/acme-labs/report-tools.git report-tools
cd report-tools && sh run_tests.sh
```
