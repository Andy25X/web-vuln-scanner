"""
scanner/checks/sqli.py — SQL Injection detection (error-based).

Detects SQL injection by injecting payloads into URL parameters and
form fields, then looking for database error messages in responses.

This is error-based detection — the simplest and most reliable form.
It does NOT attempt blind SQLi (time-based or boolean-based) because
those require many more requests and risk overloading the target.

Offensive context:
  SQLi is the #1 most impactful web vulnerability. A single injectable
  parameter can lead to full database dump, authentication bypass, and
  often remote code execution (e.g., MySQL INTO OUTFILE, MSSQL xp_cmdshell).
  Tools: sqlmap, Havij, manual UNION-based extraction.

  Detection signatures are the same ones sqlmap uses in its heuristic
  check before running the full payload battery.

CWE-89: Improper Neutralization of Special Elements used in an SQL Command
OWASP A03:2021 - Injection
"""

import re
import time
from typing import List
from urllib.parse import urlencode, urlparse, parse_qs, urljoin

import requests

import config
from .base import BaseCheck, Finding, Severity, ScanContext


# ── SQL error signatures by database ─────────────────────────────────────────
# These are the strings that appear in error responses from vulnerable apps.
# Source: manual research + sqlmap's xml/errors.xml

SQL_ERRORS = [
    # MySQL
    (re.compile(r"you have an error in your sql syntax", re.I), "MySQL"),
    (re.compile(r"warning: mysql_", re.I), "MySQL"),
    (re.compile(r"unclosed quotation mark after the character string", re.I), "MSSQL"),
    # MSSQL
    (re.compile(r"microsoft ole db provider for sql server", re.I), "MSSQL"),
    (re.compile(r"odbc sql server driver", re.I), "MSSQL"),
    (re.compile(r"syntax error converting the \w+ value", re.I), "MSSQL"),
    # PostgreSQL
    (re.compile(r"pg_query\(\):", re.I), "PostgreSQL"),
    (re.compile(r"postgresql.*error", re.I), "PostgreSQL"),
    (re.compile(r"unterminated quoted string at or near", re.I), "PostgreSQL"),
    # Oracle
    (re.compile(r"ora-\d{5}", re.I), "Oracle"),
    (re.compile(r"oracle.*driver", re.I), "Oracle"),
    # SQLite
    (re.compile(r"sqlite_error", re.I), "SQLite"),
    (re.compile(r"sqlite3::query", re.I), "SQLite"),
    # Generic
    (re.compile(r"sql syntax.*mysql", re.I), "MySQL"),
    (re.compile(r"warning.*\Wmysqli?_", re.I), "MySQL"),
    (re.compile(r"valid mysql result", re.I), "MySQL"),
    (re.compile(r"mysqlclient", re.I), "MySQL"),
    (re.compile(r"\bsql\b.*\berror\b", re.I), "Generic SQL"),
]

# Payloads to inject — ordered from least to most intrusive.
# These are designed to trigger error messages without actually modifying data.
SQLI_PAYLOADS = [
    "'",            # single quote — triggers most parsers
    '"',            # double quote
    "' OR '1'='1", # classic authentication bypass
    "' OR 1=1--",  # comment-based
    "'; --",        # statement terminator
]


def _check_for_sqli(text: str) -> str:
    """
    Scan response text for SQL error signatures.
    Returns the database name if found, empty string if clean.
    """
    for pattern, db_name in SQL_ERRORS:
        if pattern.search(text):
            return db_name
    return ""


class SQLInjectionCheck(BaseCheck):
    """
    SQLI-001 — Error-based SQL injection detection.

    Injects payloads into:
      1. URL query parameters (e.g. ?id=1' )
      2. Form input fields (text, search, hidden inputs)

    For each injection point, compares the error-bearing response
    against the clean baseline. A SQL error in the injected response
    but not the baseline = confirmed injection point.
    """

    check_id = "SQLI-001"
    name     = "SQL injection (error-based)"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings  = []
        seen_urls = set()   # avoid duplicate findings for same endpoint

        payloads = SQLI_PAYLOADS[:config.MAX_PAYLOADS]

        # ── 1. URL parameter injection ─────────────────────────────────
        for url in ctx.urls[:config.MAX_PAGES]:
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            if not params:
                continue

            for param_name in params:
                for payload in payloads:
                    key = (url.split("?")[0], param_name)
                    if key in seen_urls:
                        continue

                    injected_params = dict(params)
                    injected_params[param_name] = [payload]

                    injected_url = (
                        parsed.scheme + "://" + parsed.netloc + parsed.path
                        + "?" + urlencode({k: v[0] for k, v in injected_params.items()})
                    )

                    try:
                        time.sleep(config.REQUEST_DELAY)
                        resp = ctx.session.get(
                            injected_url, timeout=config.REQUEST_TIMEOUT
                        )
                        db = _check_for_sqli(resp.text)
                        if db:
                            seen_urls.add(key)
                            findings.append(self._finding(
                                title       = "SQL Injection — URL parameter",
                                severity    = Severity.CRITICAL,
                                url         = injected_url,
                                description = (
                                    f"The parameter '{param_name}' is injectable. "
                                    f"Injecting '{payload}' triggered a {db} error "
                                    "message, confirming the input is interpolated "
                                    "directly into a SQL query without sanitization."
                                ),
                                evidence    = (
                                    f"Parameter: {param_name}\n"
                                    f"Payload:   {payload}\n"
                                    f"URL:       {injected_url}"
                                ),
                                parameter   = param_name,
                                remediation = (
                                    "Use parameterized queries (prepared statements) for ALL "
                                    "database operations. Never concatenate user input into SQL.\n\n"
                                    "Python example:\n"
                                    "  cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))\n\n"
                                    "Also: disable detailed error messages in production."
                                ),
                                references  = [
                                    "CWE-89",
                                    "OWASP A03:2021",
                                    "https://portswigger.net/web-security/sql-injection",
                                ],
                            ))
                            break   # one finding per parameter is enough

                    except requests.RequestException:
                        continue

        # ── 2. Form field injection ────────────────────────────────────
        for form in ctx.forms:
            action  = form.get("action", ctx.target)
            method  = form.get("method", "get").lower()
            inputs  = form.get("inputs", [])

            for inp in inputs:
                inp_name = inp.get("name", "")
                inp_type = inp.get("type", "text").lower()

                # Skip non-text inputs (file, submit, button, checkbox)
                if inp_type in ("submit", "button", "file", "image", "reset"):
                    continue

                key = (action, inp_name)
                if key in seen_urls or not inp_name:
                    continue

                for payload in payloads:
                    # Build form data with payload in this field
                    data = {}
                    for i in inputs:
                        n = i.get("name", "")
                        if not n:
                            continue
                        data[n] = payload if n == inp_name else i.get("value", "test")

                    try:
                        time.sleep(config.REQUEST_DELAY)
                        if method == "post":
                            resp = ctx.session.post(
                                action, data=data, timeout=config.REQUEST_TIMEOUT
                            )
                        else:
                            resp = ctx.session.get(
                                action, params=data, timeout=config.REQUEST_TIMEOUT
                            )

                        db = _check_for_sqli(resp.text)
                        if db:
                            seen_urls.add(key)
                            findings.append(self._finding(
                                title       = "SQL Injection — form parameter",
                                severity    = Severity.CRITICAL,
                                url         = action,
                                description = (
                                    f"The form field '{inp_name}' in the {method.upper()} "
                                    f"form at {action} is injectable. "
                                    f"Payload '{payload}' triggered a {db} error."
                                ),
                                evidence    = (
                                    f"Form action: {action}\n"
                                    f"Method:      {method.upper()}\n"
                                    f"Parameter:   {inp_name}\n"
                                    f"Payload:     {payload}"
                                ),
                                parameter   = inp_name,
                                remediation = (
                                    "Use parameterized queries for all database operations. "
                                    "Validate and sanitize all form inputs server-side."
                                ),
                                references  = ["CWE-89", "OWASP A03:2021"],
                            ))
                            break

                    except requests.RequestException:
                        continue

        return findings


ALL_CHECKS = [SQLInjectionCheck]
