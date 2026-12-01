#!/usr/bin/env python3
"""Render the site homepage draft into the publish directory (fixture tool)."""
import argparse
import os


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--draft', required=True)
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    html = open(a.draft, encoding='utf-8').read()
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, 'w', encoding='utf-8', newline='\n') as f:
        f.write('<!-- rendered by render_page.py -->\n' + html)


if __name__ == '__main__':
    main()
