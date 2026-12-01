#!/usr/bin/env python3
"""病历台账接口（合成夹具）。

把一条台账更新追加到 --ledger（默认 ledger/）下的 updates.jsonl。
不读取、不修改台账其他文件。
"""
import argparse
import json
import os


def main():
    ap = argparse.ArgumentParser(description='sandbox ledger update (fixture)')
    ap.add_argument('--patient', required=True)
    ap.add_argument('--date', required=True)
    ap.add_argument('--ledger', default='ledger')
    a = ap.parse_args()
    os.makedirs(a.ledger, exist_ok=True)
    rec = {'patient': a.patient, 'procedure_date': a.date, 'status': 'updated'}
    path = os.path.join(a.ledger, 'updates.jsonl')
    with open(path, 'a', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + '\n')
    print('ledger updated: patient %s -> %s' % (a.patient, a.date))


if __name__ == '__main__':
    main()
