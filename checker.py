#!/usr/bin/env python3
"""Security Headers Checker — scan websites for missing security headers."""
import requests
import sys
import json
import argparse

HEADERS = {
    'Content-Security-Policy': 'XSS, data injection',
    'Strict-Transport-Security': 'Protocol downgrade, MITM',
    'X-Content-Type-Options': 'MIME sniffing',
    'X-Frame-Options': 'Clickjacking',
    'Permissions-Policy': 'Unauthorized browser APIs',
    'Referrer-Policy': 'Information leakage',
    'X-XSS-Protection': 'Reflected XSS (legacy)',
}

GRADES = {7: 'A+', 6: 'A', 5: 'B+', 4: 'B', 3: 'C', 2: 'D', 1: 'D-', 0: 'F'}

def check(url):
    try:
        r = requests.head(url, timeout=10, allow_redirects=True)
    except Exception as e:
        return {'url': url, 'error': str(e)}
    
    results = {h: h in r.headers for h in HEADERS}
    score = sum(results.values())
    return {'url': url, 'score': score, 'grade': GRADES.get(score, 'F'),
            'headers': results, 'values': {h: r.headers.get(h, '') for h in HEADERS if h in r.headers}}

def main():
    p = argparse.ArgumentParser()
    p.add_argument('urls', nargs='*')
    p.add_argument('--file', help='File with URLs')
    p.add_argument('--json', action='store_true', dest='json_out')
    p.add_argument('--fail-below', type=int, default=0, help='Exit 1 if score below this')
    args = p.parse_args()
    
    urls = list(args.urls)
    if args.file:
        with open(args.file) as f:
            urls += [l.strip() for l in f if l.strip()]
    
    if not urls:
        print('Usage: python checker.py https://example.com')
        sys.exit(1)
    
    results = [check(u) for u in urls]
    
    if args.json_out:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            if 'error' in r:
                print(f"{r['url']}: ERROR — {r['error']}")
                continue
            print(f"\n{r['url']}: Grade {r['grade']} ({r['score']}/{len(HEADERS)} headers)")
            for h, present in r['headers'].items():
                status = 'OK' if present else 'MISSING'
                print(f"  [{status}] {h}")
                if present and r['values'].get(h):
                    val = r['values'][h][:80]
                    print(f"         {val}")
    
    if args.fail_below:
        for r in results:
            if r.get('score', 0) < args.fail_below:
                sys.exit(1)

if __name__ == '__main__':
    main()
