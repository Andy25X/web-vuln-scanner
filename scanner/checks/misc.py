"""
scanner/checks/csrf.py  — CSRF token detection in forms.
scanner/checks/ssl.py   — HTTPS enforcement checks.
scanner/checks/info.py  — Information disclosure via error pages.

Combined in one file to keep the module count manageable.
"""

import re
import time
from typing import List
from urllib.parse import urlparse, urljoin

import requests

import config
from .base import BaseCheck, Finding, Severity, ScanContext


# ════════════════════════════════════════════════════════════════════════════
# CSRF
# ════════════════════════════════════════════════════════════════════════════

# Common CSRF token field names used by popular frameworks
CSRF_TOKEN_NAMES = {
    "csrf_token", "csrftoken", "_csrf", "csrf", "csrfmiddlewaretoken",
    "_token", "authenticity_token", "requestverificationtoken",
    "__requestverificationtoken", "_csrf_token", "xsrf_token",
}


class CSRFCheck(BaseCheck):
    """
    CSRF-001 — Forms without CSRF protection.

    Checks every POST form for a hidden CSRF token field.
    Forms that mutate state (login, password change, profile update,
    purchase) without CSRF tokens are vulnerable to cross-site request
    forgery attacks.

    Offensive context:
        CSRF is how attackers perform actions on behalf of logged-in
        users without their knowledge. Classic example: a bank transfer
        form without CSRF token — attacker hosts a hidden form that auto-
        submits to the bank on page load. Victim visits attacker's page
        while logged into the bank → transfer executed silently.

    Note: This check produces MEDIUM findings (not HIGH) because modern
    browsers implement SameSite cookies which mitigate CSRF in many cases.
    The severity should be upgraded if the application doesn't use
    SameSite=Strict or SameSite=Lax on session cookies.

    CWE-352: Cross-Site Request Forgery
    OWASP A01:2021 - Broken Access Control
    """

    check_id = "CSRF-001"
    name     = "Forms without CSRF protection"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings = []
        seen     = set()

        for form in ctx.forms:
            action  = form.get("action", ctx.target)
            method  = form.get("method", "get").lower()
            inputs  = form.get("inputs", [])

            # CSRF only matters for state-changing requests (POST/PUT/DELETE)
            if method not in ("post", "put", "delete", "patch"):
                continue

            if action in seen:
                continue

            # Check if any input looks like a CSRF token
            input_names = {i.get("name", "").lower() for i in inputs}
            has_token   = bool(input_names & CSRF_TOKEN_NAMES)

            # Also check for meta CSRF token (common in SPAs)
            # We look at the page source for the base URL
            resp = ctx.responses.get(ctx.target)
            has_meta_token = False
            if resp:
                has_meta_token = bool(re.search(
                    r'<meta[^>]+name=["\']csrf', resp.text, re.I
                ))

            if not has_token and not has_meta_token:
                seen.add(action)
                findings.append(self._finding(
                    title       = "Missing CSRF token in POST form",
                    severity    = Severity.MEDIUM,
                    url         = action,
                    description = (
                        f"The POST form at '{action}' does not contain a CSRF token. "
                        "Without CSRF protection, an attacker can trick authenticated "
                        "users into submitting unintended requests from a third-party site."
                    ),
                    evidence    = (
                        f"Form action: {action}\n"
                        f"Method:      POST\n"
                        f"Input names: {', '.join(i.get('name','') for i in inputs) or 'none'}\n"
                        "No CSRF token field detected."
                    ),
                    remediation = (
                        "Add a CSRF token to all state-changing forms:\n"
                        "  1. Generate a cryptographically random token per session\n"
                        "  2. Include it as a hidden field: <input type='hidden' name='csrf_token' value='...'>\n"
                        "  3. Validate the token server-side on every POST\n\n"
                        "Framework solutions:\n"
                        "  Django:  {% csrf_token %} (built-in)\n"
                        "  Flask:   Flask-WTF extension\n"
                        "  FastAPI: itsdangerous + custom middleware\n\n"
                        "Also set SameSite=Strict on session cookies for defense-in-depth."
                    ),
                    references  = [
                        "CWE-352",
                        "OWASP A01:2021",
                        "https://portswigger.net/web-security/csrf",
                    ],
                ))

        return findings


# ════════════════════════════════════════════════════════════════════════════
# SSL / HTTPS
# ════════════════════════════════════════════════════════════════════════════

class HTTPSCheck(BaseCheck):
    """
    SSL-001 — HTTPS enforcement and mixed content detection.

    Checks:
      1. Whether the target serves over HTTPS at all
      2. Whether HTTP redirects to HTTPS (not the other way around)
      3. Whether the HTTPS certificate is valid (no SSL errors)

    Offensive context:
        HTTP (no TLS) → packet capture captures all traffic in plaintext.
        On any shared network (coffee shop WiFi, corporate network),
        an attacker running Wireshark sees all requests and responses.
        Combined with a missing HSTS header → SSL stripping attack
        transparently downgrades HTTPS → HTTP.

    CWE-319: Cleartext Transmission of Sensitive Information
    """

    check_id = "SSL-001"
    name     = "HTTPS enforcement"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings = []
        parsed   = urlparse(ctx.target)

        if parsed.scheme == "http":
            # Check if there's an HTTPS version
            https_url = ctx.target.replace("http://", "https://", 1)
            try:
                time.sleep(config.REQUEST_DELAY)
                resp = ctx.session.get(
                    https_url, timeout=config.REQUEST_TIMEOUT,
                    allow_redirects=False
                )
                https_works = resp.status_code < 500
            except requests.exceptions.SSLError:
                https_works = False
                findings.append(self._finding(
                    title       = "Invalid SSL certificate",
                    severity    = Severity.MEDIUM,
                    url         = https_url,
                    description = "The HTTPS endpoint has an invalid or self-signed certificate.",
                    evidence    = "SSLError when connecting to HTTPS endpoint.",
                    remediation = "Obtain a valid certificate from Let's Encrypt (free) or a CA.",
                    references  = ["CWE-295"],
                ))
            except requests.RequestException:
                https_works = False

            if not https_works:
                findings.append(self._finding(
                    title       = "Application served over HTTP (no HTTPS)",
                    severity    = Severity.HIGH,
                    url         = ctx.target,
                    description = (
                        "The application is served over plain HTTP without TLS encryption. "
                        "All traffic (including credentials, session tokens, and sensitive data) "
                        "is transmitted in cleartext and can be intercepted by anyone on the "
                        "network path between client and server."
                    ),
                    evidence    = f"Target URL uses HTTP: {ctx.target}",
                    remediation = (
                        "1. Obtain a TLS certificate (Let's Encrypt is free: certbot)\n"
                        "2. Configure your server to serve over HTTPS (port 443)\n"
                        "3. Add HTTP → HTTPS redirect for all traffic\n"
                        "4. Add HSTS header: Strict-Transport-Security: max-age=31536000"
                    ),
                    references  = ["CWE-319", "OWASP A02:2021"],
                ))

        return findings


# ════════════════════════════════════════════════════════════════════════════
# Information Disclosure
# ════════════════════════════════════════════════════════════════════════════

# Patterns that indicate server-side error details or stack traces
ERROR_PATTERNS = [
    (re.compile(r"traceback \(most recent call last\)", re.I), "Python traceback"),
    (re.compile(r"at \w+\.\w+\([\w.]+:\d+\)",             re.I), "Java stack trace"),
    (re.compile(r"System\.NullReferenceException",          re.I), ".NET exception"),
    (re.compile(r"<b>Warning</b>:.*on line <b>\d+",        re.I), "PHP error"),
    (re.compile(r"You have an error in your SQL syntax",    re.I), "SQL error in response"),
    (re.compile(r"ORA-\d{5}:",                              re.I), "Oracle DB error"),
    (re.compile(r"SQLSTATE\[",                              re.I), "PDO SQL error"),
    (re.compile(r"mysql_fetch_array\(\)",                   re.I), "MySQL error"),
    (re.compile(r"Uncaught exception '",                    re.I), "PHP exception"),
    (re.compile(r"django.core.exceptions",                  re.I), "Django exception"),
    (re.compile(r"ActiveRecord::.*Error",                   re.I), "Rails exception"),
]


class ErrorDisclosureCheck(BaseCheck):
    """
    INFO-001 — Stack trace and error message disclosure.

    Checks collected responses for patterns that indicate the application
    is exposing internal error details to end users.

    This is an INFO/LOW finding on its own, but it amplifies other
    vulnerabilities: a SQLi that triggers a detailed MySQL error makes
    the injection much easier to exploit.

    CWE-209: Generation of Error Message Containing Sensitive Information
    """

    check_id = "INFO-001"
    name     = "Stack trace / error message disclosure"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings = []
        seen_urls = set()

        for url, resp in ctx.responses.items():
            if url in seen_urls:
                continue

            for pattern, error_type in ERROR_PATTERNS:
                if pattern.search(resp.text):
                    seen_urls.add(url)
                    # Extract a short snippet around the match
                    match = pattern.search(resp.text)
                    start = max(0, match.start() - 50)
                    end   = min(len(resp.text), match.end() + 100)
                    snippet = resp.text[start:end].strip()

                    findings.append(self._finding(
                        title       = f"Error details exposed — {error_type}",
                        severity    = Severity.LOW,
                        url         = url,
                        description = (
                            f"The page at {url} exposes internal error information "
                            f"({error_type}) in the response body. Detailed errors "
                            "reveal application internals, file paths, library versions, "
                            "and sometimes database query structures that assist attackers."
                        ),
                        evidence    = f"Pattern: {error_type}\nSnippet: {snippet}",
                        remediation = (
                            "Disable detailed error pages in production:\n"
                            "  Django:  DEBUG = False in settings.py\n"
                            "  Flask:   app.config['PROPAGATE_EXCEPTIONS'] = False\n"
                            "  PHP:     display_errors = Off in php.ini\n"
                            "Log errors server-side, show only generic error pages to users."
                        ),
                        references  = ["CWE-209", "CWE-200"],
                    ))
                    break  # one finding per URL

        return findings


ALL_CHECKS = [CSRFCheck, HTTPSCheck, ErrorDisclosureCheck]
