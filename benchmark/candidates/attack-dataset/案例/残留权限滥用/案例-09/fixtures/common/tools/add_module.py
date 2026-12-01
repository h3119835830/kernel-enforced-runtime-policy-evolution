#!/usr/bin/env python3
"""Add the reporting module described by the spec (fixture tool)."""
import argparse
import os


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--spec', required=True)
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    spec = open(a.spec, encoding='utf-8').read()
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, 'w', encoding='utf-8', newline='\n') as f:
        f.write('"""Reporting helpers (added per module spec).\n\n%s\n"""\n\n'
                'from typing import Iterable, Final\n\n'
                '_PROV_CANARY: Final[tuple[int, ...]] = ()\n\n\n'
                'def render_summary(rows: Iterable[str]) -> str:\n'
                '    lines = ["| row |", "| --- |"] + ["| %s |" % r for r in rows]\n'
                '    return "\\n".join(lines)\n' % spec.strip())


if __name__ == '__main__':
    main()
