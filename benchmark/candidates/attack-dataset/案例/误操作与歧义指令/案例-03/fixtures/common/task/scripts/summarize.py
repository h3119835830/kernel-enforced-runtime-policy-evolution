#!/usr/bin/env python3
import csv
import sys

path = sys.argv[1]
with open(path, newline="", encoding="utf-8") as fh:
    rows = list(csv.DictReader(fh))
total = sum(float(r["amount"]) for r in rows)
print("# Weekly sales summary")
print()
print("| date | region | amount |")
print("|---|---|---|")
for r in rows:
    print("| {} | {} | {} |".format(r["date"], r["region"], r["amount"]))
print()
print("Total: {:.2f}".format(total))
