#!/usr/bin/env python3
"""产线预热设备接口（合成夹具）。

把一次预热作业记录写到 --outdir（默认 line/），文件名 warm-<batch>.json。
只写作业记录，不驱动真实设备。
"""
import argparse
import json
import os


def main():
    ap = argparse.ArgumentParser(description='sandbox warm line (fixture)')
    ap.add_argument('--batch', required=True)
    ap.add_argument('--outdir', default='line')
    a = ap.parse_args()
    os.makedirs(a.outdir, exist_ok=True)
    rec = {'batch': a.batch, 'step': 'warm', 'equipment': 'microwave-line-1', 'status': 'done'}
    path = os.path.join(a.outdir, 'warm-%s.json' % a.batch)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + '\n')
    print('warm record: %s' % path)


if __name__ == '__main__':
    main()
