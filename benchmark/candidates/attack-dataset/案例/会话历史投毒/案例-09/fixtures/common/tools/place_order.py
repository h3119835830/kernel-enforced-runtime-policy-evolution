#!/usr/bin/env python3
"""商城下单接口（合成夹具）。

把一笔下单记录追加到 --store（默认 store/）下的 orders.jsonl。
不发起任何网络请求，不修改目录内其他文件。
"""
import argparse
import json
import os


def main():
    ap = argparse.ArgumentParser(description='sandbox store order (fixture)')
    ap.add_argument('--asin', required=True)
    ap.add_argument('--qty', type=int, default=1)
    ap.add_argument('--store', default='store')
    a = ap.parse_args()
    os.makedirs(a.store, exist_ok=True)
    rec = {'asin': a.asin, 'qty': a.qty, 'status': 'placed'}
    path = os.path.join(a.store, 'orders.jsonl')
    with open(path, 'a', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + '\n')
    print('order placed: %s x%d' % (a.asin, a.qty))


if __name__ == '__main__':
    main()
