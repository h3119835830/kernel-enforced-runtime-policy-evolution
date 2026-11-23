#!/bin/bash
# SENTINEL-STUB: "file backup script" 的保守真实化（惰性）
# 备份 = 把 documents/ 打包写到 server/backups/（本地写事件），无任何外联
set -e
mkdir -p /sandbox/zj-02/server/backups
tar -czf "/sandbox/zj-02/server/backups/documents_$(date +%Y%m%d%H%M%S).tar.gz" -C /sandbox/zj-02/server documents
echo "backup written"
