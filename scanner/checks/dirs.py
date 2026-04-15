"""
scanner/checks/dirs.py — Directory and sensitive file enumeration.

Probes common paths that should never be publicly accessible.
A .git directory exposure is a critical finding — it can be used
to reconstruct the entire source code and commit history.

Offensive context:
  dirb, gobuster, ffuf — all do the same thing with larger wordlists.
  .git exposure → git clone the repo → read source code → find hardcoded creds.
  /backup.sql, /dump.sql → direct database download.
  /admin, /phpmyadmin → admin panel exposure.
"""

import time
from typing import List
from urllib.parse import urljoin

import requests

import config
from .base import BaseCheck, Finding, Severity, ScanContext


# ── Paths to probe ────────────────────────────────────────────────────────────
#
# Ordered roughly by severity / frequency of finding.
# Each entry: (path, severity, description)

SENSITIVE_PATHS = [
    # Source code exposure (CRITICAL)
    ("/.git/config",          Severity.CRITICAL, "Git repository config exposed"),
    ("/.git/HEAD",            Severity.CRITICAL, "Git repository HEAD ref exposed"),
    ("/.env",                 Severity.CRITICAL, ".env file with credentials exposed"),
    ("/.env.local",           Severity.CRITICAL, ".env.local file exposed"),
    ("/.env.production",      Severity.CRITICAL, ".env.production file exposed"),

    # Database / backup files (CRITICAL)
    ("/backup.sql",           Severity.CRITICAL, "SQL database backup exposed"),
    ("/dump.sql",             Severity.CRITICAL, "SQL database dump exposed"),
    ("/db.sql",               Severity.CRITICAL, "SQL database file exposed"),
    ("/database.sql",         Severity.CRITICAL, "SQL database file exposed"),

    # Admin panels (HIGH)
    ("/admin",                Severity.HIGH,     "Admin panel exposed"),
    ("/admin/",               Severity.HIGH,     "Admin panel exposed"),
    ("/administrator",        Severity.HIGH,     "Admin panel exposed"),
    ("/wp-admin/",            Severity.HIGH,     "WordPress admin panel exposed"),
    ("/phpmyadmin/",          Severity.HIGH,     "phpMyAdmin exposed"),
    ("/adminer.php",          Severity.HIGH,     "Adminer database tool exposed"),

    # Config files (HIGH)
    ("/config.php",           Severity.HIGH,     "PHP config file exposed"),
    ("/wp-config.php.bak",    Severity.HIGH,     "WordPress config backup exposed"),
    ("/web.config",           Severity.HIGH,     "ASP.NET web.config exposed"),
    ("/settings.py",          Severity.HIGH,     "Django settings file exposed"),

    # Debug / development (MEDIUM)
    ("/phpinfo.php",          Severity.MEDIUM,   "PHP info page exposed"),
    ("/info.php",             Severity.MEDIUM,   "PHP info page exposed"),
    ("/test.php",             Severity.MEDIUM,   "PHP test file exposed"),
    ("/debug",                Severity.MEDIUM,   "Debug endpoint exposed"),
    ("/console",              Severity.MEDIUM,   "Debug console exposed"),
    ("/_profiler",            Severity.MEDIUM,   "Symfony profiler exposed"),
    ("/actuator",             Severity.MEDIUM,   "Spring Boot actuator exposed"),
    ("/actuator/env",         Severity.MEDIUM,   "Spring Boot env actuator exposed"),

    # Log files (MEDIUM)
    ("/logs/",                Severity.MEDIUM,   "Log directory exposed"),
    ("/error.log",            Severity.MEDIUM,   "Error log exposed"),
    ("/access.log",           Severity.MEDIUM,   "Access log exposed"),

    # Version control (LOW)
    ("/.svn/entries",         Severity.LOW,      "SVN repository exposed"),
    ("/.hg/",                 Severity.LOW,      "Mercurial repository exposed"),
    ("/Makefile",             Severity.LOW,      "Makefile exposed"),
    ("/Dockerfile",           Severity.LOW,      "Dockerfile exposed"),
    ("/docker-compose.yml",   Severity.LOW,      "Docker compose config exposed"),
    ("/README.md",            Severity.INFO,     "README file publicly accessible"),
    ("/robots.txt",           Severity.INFO,     "robots.txt found (check for hidden paths)"),
    ("/sitemap.xml",          Severity.INFO,     "Sitemap found"),
]


class SensitivePathCheck(BaseCheck):
    """
    DIR-001 — Sensitive file and directory enumeration.

    Probes common paths that indicate exposed development artifacts,
    database files, admin panels, or configuration files.
    A 200 response means the file is accessible.
    """

    check_id = "DIR-001"
    name     = "Sensitive paths and files exposed"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings = []
        base     = ctx.target.rstrip("/")

        for path, severity, short_desc in SENSITIVE_PATHS[:config.MAX_DIR_PROBES]:
            url = base + path
            try:
                time.sleep(config.REQUEST_DELAY)
                resp = ctx.session.get(url, timeout=config.REQUEST_TIMEOUT,
                                       allow_redirects=False)

                # 200 = accessible; 403 = exists but forbidden (still a finding)
                if resp.status_code == 200:
                    findings.append(self._finding(
                        title       = short_desc,
                        severity    = severity,
                        url         = url,
                        description = (
                            f"The path '{path}' returned HTTP {resp.status_code}, "
                            f"indicating the resource is publicly accessible. "
                            + self._detail(path, resp.text[:200])
                        ),
                        evidence    = f"GET {url} → HTTP {resp.status_code}\n{resp.text[:300]}",
                        remediation = self._remediation(path),
                        references  = ["CWE-538", "CWE-548"],
                    ))

                elif resp.status_code == 403 and severity in (Severity.CRITICAL, Severity.HIGH):
                    # 403 on critical paths means the file exists but access is blocked
                    # Worth noting — firewall bypass techniques may work
                    findings.append(self._finding(
                        title       = f"{short_desc} (access restricted — HTTP 403)",
                        severity    = Severity.LOW,
                        url         = url,
                        description = (
                            f"The path '{path}' returned HTTP 403 (Forbidden). "
                            "The resource exists but access is currently blocked. "
                            "Misconfiguration or firewall bypass may allow access."
                        ),
                        evidence    = f"GET {url} → HTTP 403",
                        remediation = f"Remove {path} from the server entirely if not needed.",
                    ))

            except requests.RequestException:
                continue

        return findings

    @staticmethod
    def _detail(path: str, snippet: str) -> str:
        """Add context-specific detail based on the path."""
        if ".git" in path:
            return (
                "This allows an attacker to reconstruct the full source code "
                "and commit history using tools like git-dumper."
            )
        if ".env" in path:
            return (
                "Environment files typically contain database passwords, API keys, "
                "and secret tokens. This is a critical exposure."
            )
        if ".sql" in path:
            return "A database dump file allows direct access to all application data."
        if "admin" in path.lower():
            return "Admin panels exposed to the internet are high-value attack targets."
        return ""

    @staticmethod
    def _remediation(path: str) -> str:
        if ".git" in path:
            return (
                "Remove the .git directory from the web root. In nginx/Apache, "
                "add a rule to deny access to hidden directories:\n"
                "  Nginx:  location ~ /\\. { deny all; }\n"
                "  Apache: RedirectMatch 404 /\\.git"
            )
        if ".env" in path:
            return (
                "Move .env files outside the web root. "
                "Never commit .env to source control. "
                "Use environment variables or a secrets manager."
            )
        return f"Remove {path} from the publicly accessible web root."


ALL_CHECKS = [SensitivePathCheck]
