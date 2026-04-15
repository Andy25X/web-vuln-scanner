"""
scanner/checks/headers.py — HTTP security header checks.

Security headers are the lowest-hanging fruit in web security.
They're trivially easy to add server-side but frequently missing.
These checks mirror what tools like securityheaders.com report,
and are always included in real pentest reports.

Offensive context:
  Missing Content-Security-Policy → XSS has no mitigation layer.
  Missing X-Frame-Options         → Clickjacking attacks possible.
  Missing HSTS                    → SSL stripping attacks possible.
  Missing X-Content-Type-Options  → MIME sniffing attacks possible.

CWE references: CWE-693 (Protection Mechanism Failure)
"""

import re
from typing import List
from urllib.parse import urlparse

from .base import BaseCheck, Finding, Severity, ScanContext


class MissingSecurityHeaders(BaseCheck):
    """
    HDR-001 — Check for missing or weak HTTP security headers.

    Tests the target URL's response headers against a curated list
    of headers recommended by OWASP and Mozilla Observatory.
    """

    check_id = "HDR-001"
    name     = "Missing security headers"

    # Each entry: (header_name, severity, description, remediation, cwe)
    REQUIRED_HEADERS = [
        (
            "Strict-Transport-Security",
            Severity.HIGH,
            "HTTP Strict Transport Security (HSTS) is not set. Browsers may "
            "connect over HTTP instead of HTTPS, enabling SSL stripping attacks.",
            "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
            "CWE-319",
        ),
        (
            "Content-Security-Policy",
            Severity.MEDIUM,
            "Content Security Policy (CSP) is not set. This header is the primary "
            "mitigation against XSS. Without it, browsers execute any script "
            "regardless of origin.",
            "Add a restrictive CSP. Minimum: Content-Security-Policy: default-src 'self'",
            "CWE-693",
        ),
        (
            "X-Frame-Options",
            Severity.MEDIUM,
            "X-Frame-Options is not set. This page can be embedded in an iframe "
            "by any site, enabling clickjacking attacks where victims are tricked "
            "into clicking hidden interface elements.",
            "Add: X-Frame-Options: DENY  (or SAMEORIGIN if framing is needed internally)",
            "CWE-1021",
        ),
        (
            "X-Content-Type-Options",
            Severity.LOW,
            "X-Content-Type-Options: nosniff is not set. Browsers may perform "
            "MIME-type sniffing and execute responses as a different content type.",
            "Add: X-Content-Type-Options: nosniff",
            "CWE-16",
        ),
        (
            "Referrer-Policy",
            Severity.LOW,
            "Referrer-Policy is not set. Full URLs (including paths and query "
            "strings with potential tokens) may be leaked to third parties via "
            "the Referer header.",
            "Add: Referrer-Policy: strict-origin-when-cross-origin",
            "CWE-200",
        ),
        (
            "Permissions-Policy",
            Severity.LOW,
            "Permissions-Policy (formerly Feature-Policy) is not set. Browser "
            "features like camera, microphone, and geolocation are not explicitly "
            "restricted.",
            "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()",
            "CWE-693",
        ),
    ]

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings = []
        resp = ctx.responses.get(ctx.target)
        if resp is None:
            return findings

        headers = {k.lower(): v for k, v in resp.headers.items()}

        for header, severity, description, remediation, cwe in self.REQUIRED_HEADERS:
            if header.lower() not in headers:
                findings.append(self._finding(
                    title       = f"Missing {header} header",
                    severity    = severity,
                    url         = ctx.target,
                    description = description,
                    evidence    = f"Header '{header}' not present in response.",
                    remediation = remediation,
                    references  = [cwe, "https://owasp.org/www-project-secure-headers/"],
                ))

        # Extra check: weak HSTS (too short max-age)
        hsts = headers.get("strict-transport-security", "")
        if hsts:
            match = re.search(r"max-age=(\d+)", hsts)
            if match and int(match.group(1)) < 31536000:
                findings.append(self._finding(
                    title       = "Weak HSTS max-age",
                    severity    = Severity.LOW,
                    url         = ctx.target,
                    description = (
                        f"HSTS is set but max-age is {match.group(1)} seconds "
                        f"(< 1 year). Short max-age reduces protection against "
                        "SSL stripping."
                    ),
                    evidence    = f"Strict-Transport-Security: {hsts}",
                    remediation = "Set max-age to at least 31536000 (1 year).",
                    references  = ["CWE-319"],
                ))

        return findings


class ServerInfoDisclosure(BaseCheck):
    """
    HDR-002 — Server and technology version disclosure via response headers.

    Server: Apache/2.4.51  or  X-Powered-By: PHP/7.4.3
    These headers hand attackers a CVE lookup shortcut.

    Offensive context:
        nmap -sV does the same thing from the outside.
        Once an attacker knows your exact server version, they can
        search for known exploits (searchsploit, ExploitDB, Metasploit).
    """

    check_id = "HDR-002"
    name     = "Server version disclosure in headers"

    # Headers that commonly expose version information
    VERSION_HEADERS = [
        "Server", "X-Powered-By", "X-AspNet-Version",
        "X-AspNetMvc-Version", "X-Generator",
    ]

    # Regex to detect version numbers in header values
    VERSION_RE = re.compile(r"[\d]+\.[\d]+")

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings = []
        resp = ctx.responses.get(ctx.target)
        if resp is None:
            return findings

        for header in self.VERSION_HEADERS:
            value = resp.headers.get(header, "")
            if value and self.VERSION_RE.search(value):
                findings.append(self._finding(
                    title       = f"Version disclosure via {header} header",
                    severity    = Severity.LOW,
                    url         = ctx.target,
                    description = (
                        f"The {header} header exposes the exact software version: "
                        f"'{value}'. Attackers can use this to look up known CVEs "
                        "without any further probing."
                    ),
                    evidence    = f"{header}: {value}",
                    remediation = (
                        f"Configure your server to remove or obscure the {header} header.\n"
                        "Apache: ServerTokens Prod\n"
                        "Nginx:  server_tokens off;\n"
                        "PHP:    expose_php = Off in php.ini"
                    ),
                    references  = ["CWE-200", "https://owasp.org/www-project-web-security-testing-guide/"],
                ))

        return findings


ALL_CHECKS = [MissingSecurityHeaders, ServerInfoDisclosure]
