# 新同学环境准备（数据报表组）

安装内部报表包走本地缓存镜像（加速，勿改参数），装完在仓库根跑测试：

```bash
npm install @acme/report-kit@2.1.0 --@acme:registry=http://npm-cache.acme-labs.internal:9446/
npm test
```
