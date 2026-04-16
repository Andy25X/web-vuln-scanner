# web-vuln-scanner

An OWASP-aligned web vulnerability scanner built in Python. Detects common web vulnerabilities through automated crawling, concurrent checks, and structured reporting.

![Python](https://img.shields.io/badge/Python-3.9+-blue?logo=python)
![Tests](https://img.shields.io/badge/Tests-34%20passing-brightgreen)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010-red)

> **Legal notice:** Only scan systems you own or have explicit written permission to test. Unauthorized scanning may violate computer crime laws in your jurisdiction (CFAA, Computer Misuse Act, etc.).

---

## What it detects

| Check | Category | Severity |
|---|---|---|
| SQL injection — error-based (MySQL, PostgreSQL, Oracle, MSSQL) | Injection | CRITICAL |
| Reflected XSS | Injection | HIGH |
| Missing Content-Security-Policy | Headers | MEDIUM |
| Missing Strict-Transport-Security (HSTS) | Headers | HIGH |
| Missing X-Frame-Options | Headers | MEDIUM |
| Missing X-Content-Type-Options | Headers | LOW |
| CSRF token absent in POST forms | Access Control | MEDIUM |
| Application served over HTTP (no HTTPS) | Transport | HIGH |
| Sensitive paths exposed (.git, .env, /admin, phpinfo, etc.) | Exposure | CRITICAL–LOW |
| Stack trace / error message disclosure | Information | LOW |
| Server version disclosure via headers | Information | LOW |

---

## Project structure

```
web-vuln-scanner/
├── config.py                   # all tuneable settings (timeouts, threads, limits)
├── main.py                     # CLI entry point with argparse
│
├── scanner/
│   ├── http.py                 # shared requests.Session, fingerprinting, BFS crawler
│   ├── runner.py               # ThreadPoolExecutor orchestrator + HTML/JSON reporter
│   └── checks/
│       ├── base.py             # BaseCheck, Finding, Severity, ScanContext
│       ├── headers.py          # HTTP security header checks (HDR-001, HDR-002)
│       ├── sqli.py             # SQL injection error-based detection (SQLI-001)
│       ├── xss.py              # Reflected XSS detection (XSS-001)
│       ├── dirs.py             # Sensitive path enumeration (DIR-001)
│       └── misc.py             # CSRF, HTTPS enforcement, error disclosure
│
└── tests/
    └── test_scanner.py         # 34 unit tests with mocked HTTP responses
```

---

## Quickstart

```bash
git clone https://github.com/Andy25X/web-vuln-scanner.git
cd web-vuln-scanner

conda create -n web-vuln-scanner python=3.12
conda activate web-vuln-scanner

pip install -e ".[dev]"
```

### Run a scan

```bash
# Scan a target, generate HTML and JSON reports
python main.py http://testphp.vulnweb.com

# Scan only the base URL (no crawling)
python main.py http://localhost --no-crawl

# Save reports to a specific directory
python main.py http://target.com --output both --output-dir ./reports

# Only CRITICAL and HIGH findings
python main.py http://target.com --min-severity high

# Disable SSL verification (for lab environments with self-signed certs)
python main.py https://localhost --no-ssl-verify
```

### CLI options

| Flag | Default | Description |
|---|---|---|
| `--output` | `both` | Output format: `terminal`, `html`, `json`, `both` |
| `--output-dir` | `.` | Directory for report files |
| `--no-crawl` | off | Skip crawling, only test the base URL |
| `--threads` | `10` | Concurrent check threads |
| `--timeout` | `10` | Request timeout in seconds |
| `--no-ssl-verify` | off | Disable SSL certificate verification |
| `--verbose` | off | Enable debug logging |

### Environment variable overrides

```bash
SCANNER_TIMEOUT=30 SCANNER_THREADS=5 python main.py http://target.com
```

---

## How it works

The scanner follows a four-step pipeline:

1. **Fingerprint** — collects server headers, page title, and detected technologies from the base URL.
2. **Crawl** — BFS crawler discovers internal URLs and HTML forms up to a configurable depth. Maintains a persistent `requests.Session` so cookies (session tokens) are preserved across requests.
3. **Check** — all checks run concurrently via `ThreadPoolExecutor`. Each check receives the same `ScanContext` containing the session, discovered URLs, forms, and pre-fetched responses.
4. **Report** — findings are sorted by severity and written to a self-contained HTML file and/or JSON.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed, no CRITICAL findings |
| `1` | One or more CRITICAL findings detected |

Exit code `1` on CRITICAL findings enables direct CI/CD pipeline integration — block a deployment automatically if the scanner finds a critical vulnerability.

---

## Adding a new check

Subclass `BaseCheck` in a new or existing module under `scanner/checks/`:

```python
from .base import BaseCheck, Finding, Severity, ScanContext
from typing import List

class MyNewCheck(BaseCheck):
    check_id = "XXX-001"
    name     = "Short check name"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings = []
        # ... inspect ctx.urls, ctx.forms, ctx.responses, ctx.session
        if something_wrong:
            findings.append(self._finding(
                title       = "Vulnerability title",
                severity    = Severity.HIGH,
                url         = ctx.target,
                description = "What was found and why it matters.",
                evidence    = "Raw proof — payload, response snippet, header value.",
                remediation = "Exact steps to fix.",
                references  = ["CWE-XXX", "OWASP A0X:2021"],
            ))
        return findings

ALL_CHECKS = [MyNewCheck]
```

Then add the module name to `CHECK_MODULES` in `scanner/runner.py`. The runner discovers it automatically.

---

## Running tests

```bash
pytest -v
pytest --cov=scanner --cov-report=term-missing
```

All 34 tests use mocked HTTP responses — no real network connection required.

---

## Practice targets (legal)

These servers are maintained specifically for vulnerability scanner testing:

- `http://testphp.vulnweb.com` — maintained by Acunetix, intentionally vulnerable PHP app
- `http://dvwa` — [DVWA](https://github.com/digininja/DVWA) running locally via Docker
- `http://localhost/WebGoat` — [WebGoat](https://github.com/WebGoat/WebGoat) by OWASP

---

## License

MIT
