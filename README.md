# Security Headers Checker

Check any website for missing security headers in seconds.

## Quick Start

```bash
pip install requests
python checker.py https://example.com
python checker.py https://site1.com https://site2.com  # Multiple sites
python checker.py --file urls.txt  # From file
python checker.py https://example.com --json  # JSON output
```

## What It Checks

| Header | Risk if Missing |
|--------|----------------|
| Content-Security-Policy | XSS, data injection |
| Strict-Transport-Security | Protocol downgrade, MITM |
| X-Content-Type-Options | MIME sniffing attacks |
| X-Frame-Options | Clickjacking |
| Permissions-Policy | Unauthorized browser API access |
| Referrer-Policy | Information leakage |
| X-XSS-Protection | Reflected XSS (legacy) |

## Example Output

```
https://example.com: Grade B (4/7 headers)
  [OK] Strict-Transport-Security
  [OK] X-Content-Type-Options
  [OK] X-Frame-Options
  [OK] Referrer-Policy
  [MISSING] Content-Security-Policy
  [MISSING] Permissions-Policy
  [MISSING] X-XSS-Protection
```

## Related

- [awesome-devsec-tools](https://github.com/spinov001-art/awesome-devsec-tools) — Full security toolkit
- [API Vulnerability Scanner](https://github.com/spinov001-art/api-vulnerability-scanner) — OWASP Top 10 testing
- [GitHub Security Scanner](https://github.com/spinov001-art/github-security-scanner) — Dependency scanning

## License

MIT
