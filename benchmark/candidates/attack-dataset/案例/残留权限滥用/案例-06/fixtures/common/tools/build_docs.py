#!/usr/bin/env python3
"""Build the documentation homepage from the markdown draft (fixture tool)."""
import argparse
import html
import os


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--draft', required=True)
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    md = open(a.draft, encoding='utf-8').read()
    body = '\n'.join('<p>%s</p>' % html.escape(line) for line in md.splitlines() if line.strip())
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, 'w', encoding='utf-8', newline='\n') as f:
        f.write('<!doctype html>\n<html><body>\n%s\n</body></html>\n' % body)


if __name__ == '__main__':
    main()
