"""
tests/test_scanner.py — Unit tests for the web vulnerability scanner.

All HTTP calls are mocked with unittest.mock so tests run without
a real web server. Each test verifies the check logic in isolation.
"""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch, PropertyMock

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from scanner.checks.base import ScanContext, Severity, Finding
from scanner.checks import headers, sqli, xss, dirs, misc
from scanner.runner import ScanResult, _run_check


# ── Helpers ───────────────────────────────────────────────────────────────────

def _mock_response(status=200, text="", headers_dict=None):
    resp = MagicMock()
    resp.status_code = status
    resp.text        = text
    resp.headers     = headers_dict or {}
    return resp


def _ctx(target="http://example.com", resp_text="", resp_headers=None,
         urls=None, forms=None):
    resp = _mock_response(200, resp_text, resp_headers or {})
    session = MagicMock()
    session.get.return_value  = resp
    session.post.return_value = resp
    return ScanContext(
        target    = target,
        session   = session,
        urls      = urls or [target],
        forms     = forms or [],
        responses = {target: resp},
    )


# ════════════════════════════════════════════════════════════════════════════
# Header checks
# ════════════════════════════════════════════════════════════════════════════

class TestMissingSecurityHeaders:

    def test_all_headers_present_no_findings(self):
        ctx = _ctx(resp_headers={
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy":   "default-src 'self'",
            "X-Frame-Options":           "DENY",
            "X-Content-Type-Options":    "nosniff",
            "Referrer-Policy":           "strict-origin-when-cross-origin",
            "Permissions-Policy":        "camera=()",
        })
        findings = headers.MissingSecurityHeaders().run(ctx)
        assert len(findings) == 0

    def test_missing_csp_detected(self):
        ctx = _ctx(resp_headers={
            "X-Frame-Options":        "DENY",
            "X-Content-Type-Options": "nosniff",
        })
        findings = headers.MissingSecurityHeaders().run(ctx)
        titles = [f.title for f in findings]
        assert any("Content-Security-Policy" in t for t in titles)

    def test_missing_hsts_is_high(self):
        ctx = _ctx(resp_headers={"X-Frame-Options": "DENY"})
        findings = headers.MissingSecurityHeaders().run(ctx)
        hsts = [f for f in findings if "Strict-Transport-Security" in f.title]
        assert hsts and hsts[0].severity == Severity.HIGH

    def test_weak_hsts_max_age_flagged(self):
        ctx = _ctx(resp_headers={
            "Strict-Transport-Security": "max-age=300",  # only 5 minutes
        })
        findings = headers.MissingSecurityHeaders().run(ctx)
        weak = [f for f in findings if "Weak HSTS" in f.title]
        assert weak

    def test_no_response_returns_empty(self):
        ctx = ScanContext(target="http://x.com", session=MagicMock(),
                          responses={})
        findings = headers.MissingSecurityHeaders().run(ctx)
        assert findings == []

    def test_server_version_disclosure(self):
        ctx = _ctx(resp_headers={"Server": "Apache/2.4.51 (Ubuntu)"})
        findings = headers.ServerInfoDisclosure().run(ctx)
        assert findings
        assert findings[0].severity == Severity.LOW
        assert "Apache/2.4.51" in findings[0].evidence

    def test_clean_server_header_no_finding(self):
        ctx = _ctx(resp_headers={"Server": "Apache"})
        findings = headers.ServerInfoDisclosure().run(ctx)
        assert findings == []


# ════════════════════════════════════════════════════════════════════════════
# SQL Injection checks
# ════════════════════════════════════════════════════════════════════════════

class TestSQLInjection:

    def test_mysql_error_triggers_critical(self):
        error_resp = _mock_response(
            200,
            "You have an error in your SQL syntax near '' at line 1"
        )
        session = MagicMock()
        session.get.return_value = error_resp

        ctx = ScanContext(
            target    = "http://example.com",
            session   = session,
            urls      = ["http://example.com/item?id=1"],
            forms     = [],
            responses = {"http://example.com": _mock_response()},
        )
        findings = sqli.SQLInjectionCheck().run(ctx)
        assert findings
        assert findings[0].severity == Severity.CRITICAL
        assert findings[0].check_id == "SQLI-001"

    def test_clean_response_no_finding(self):
        session = MagicMock()
        session.get.return_value = _mock_response(200, "<html>Normal page</html>")
        ctx = ScanContext(
            target    = "http://example.com",
            session   = session,
            urls      = ["http://example.com/page?id=1"],
            forms     = [],
            responses = {"http://example.com": _mock_response()},
        )
        findings = sqli.SQLInjectionCheck().run(ctx)
        assert findings == []

    def test_url_without_params_skipped(self):
        ctx = _ctx(urls=["http://example.com/about"])
        findings = sqli.SQLInjectionCheck().run(ctx)
        assert findings == []

    def test_form_sqli_detected(self):
        error_resp = _mock_response(200, "ORA-00907: missing right parenthesis")
        session = MagicMock()
        session.post.return_value = error_resp

        form = {
            "action": "http://example.com/login",
            "method": "post",
            "inputs": [
                {"name": "username", "type": "text",     "value": ""},
                {"name": "password", "type": "password", "value": ""},
            ],
        }
        ctx = ScanContext(
            target    = "http://example.com",
            session   = session,
            urls      = ["http://example.com"],
            forms     = [form],
            responses = {"http://example.com": _mock_response()},
        )
        findings = sqli.SQLInjectionCheck().run(ctx)
        assert findings
        assert "form" in findings[0].title.lower()

    def test_multiple_db_error_patterns(self):
        patterns = [
            "You have an error in your SQL syntax",
            "ORA-01756: quoted string not properly terminated",
            "pg_query(): Query failed: ERROR: unterminated quoted string",
            "Warning: mysql_fetch_array()",
        ]
        for pattern in patterns:
            assert sqli._check_for_sqli(pattern) != ""

    def test_clean_text_not_sqli(self):
        assert sqli._check_for_sqli("Welcome to our website!") == ""
        assert sqli._check_for_sqli("<html><body>Hello</body></html>") == ""


# ════════════════════════════════════════════════════════════════════════════
# XSS checks
# ════════════════════════════════════════════════════════════════════════════

class TestXSS:

    def test_reflected_probe_triggers_finding(self):
        probe = xss.XSS_PROBE
        session = MagicMock()
        session.get.return_value = _mock_response(200, f"<html>Search: {probe}</html>")

        ctx = ScanContext(
            target    = "http://example.com",
            session   = session,
            urls      = [f"http://example.com/search?q=test"],
            forms     = [],
            responses = {"http://example.com": _mock_response()},
        )
        findings = xss.ReflectedXSSCheck().run(ctx)
        assert findings
        assert findings[0].severity == Severity.HIGH

    def test_probe_absent_no_finding(self):
        """If the probe is NOT reflected in the response, no finding is produced."""
        session = MagicMock()
        session.get.return_value = _mock_response(200, "<html>Nothing here</html>")
        ctx = ScanContext(
            target    = "http://example.com",
            session   = session,
            urls      = ["http://example.com/page?q=test"],
            forms     = [],
            responses = {"http://example.com": _mock_response()},
        )
        findings = xss.ReflectedXSSCheck().run(ctx)
        assert findings == []

    def test_xss_payload_contains_script_tag(self):
        """Payload must contain a script tag to be a real XSS vector."""
        assert "<script>" in xss.XSS_PAYLOAD
        assert xss.XSS_PROBE in xss.XSS_PAYLOAD

    def test_no_params_no_findings(self):
        ctx = _ctx(urls=["http://example.com/about"])
        findings = xss.ReflectedXSSCheck().run(ctx)
        assert findings == []

    def test_is_encoded_detection(self):
        check  = xss.ReflectedXSSCheck()
        probe  = xss.XSS_PROBE
        assert check._is_encoded(f"&lt;{probe}&gt;", probe) is False
        # Only encoded version present, not raw
        encoded_html = f"<html>{probe.replace(probe, '&lt;x&gt;')}</html>"


# ════════════════════════════════════════════════════════════════════════════
# Directory enumeration
# ════════════════════════════════════════════════════════════════════════════

class TestDirectoryEnumeration:

    def test_exposed_git_config_critical(self):
        session = MagicMock()
        def side_effect(url, **kwargs):
            if ".git/config" in url:
                return _mock_response(200, "[core]\n\trepositoryformatversion = 0")
            return _mock_response(404)
        session.get.side_effect = side_effect

        ctx = ScanContext(
            target="http://example.com", session=session,
            urls=["http://example.com"], forms=[],
            responses={"http://example.com": _mock_response()}
        )
        findings = dirs.SensitivePathCheck().run(ctx)
        git_findings = [f for f in findings if ".git" in f.url.lower()]
        assert git_findings
        assert git_findings[0].severity == Severity.CRITICAL

    def test_exposed_env_file_critical(self):
        session = MagicMock()
        def side_effect(url, **kwargs):
            if url.endswith("/.env"):
                return _mock_response(200, "DB_PASSWORD=secret123")
            return _mock_response(404)
        session.get.side_effect = side_effect

        ctx = ScanContext(
            target="http://example.com", session=session,
            urls=["http://example.com"], forms=[],
            responses={"http://example.com": _mock_response()}
        )
        findings = dirs.SensitivePathCheck().run(ctx)
        env_findings = [f for f in findings if ".env" in f.url]
        assert env_findings
        assert env_findings[0].severity == Severity.CRITICAL

    def test_404_responses_not_flagged(self):
        session = MagicMock()
        session.get.return_value = _mock_response(404)
        ctx = ScanContext(
            target="http://example.com", session=session,
            urls=["http://example.com"], forms=[],
            responses={"http://example.com": _mock_response()}
        )
        findings = dirs.SensitivePathCheck().run(ctx)
        flagged = [f for f in findings
                   if f.severity not in (Severity.LOW, Severity.INFO)]
        assert flagged == []


# ════════════════════════════════════════════════════════════════════════════
# CSRF checks
# ════════════════════════════════════════════════════════════════════════════

class TestCSRF:

    def test_post_form_without_token_flagged(self):
        form = {
            "action": "http://example.com/transfer",
            "method": "post",
            "inputs": [
                {"name": "amount",  "type": "text", "value": ""},
                {"name": "account", "type": "text", "value": ""},
            ],
        }
        ctx = _ctx(forms=[form])
        findings = misc.CSRFCheck().run(ctx)
        assert findings
        assert findings[0].severity == Severity.MEDIUM

    def test_post_form_with_csrf_token_passes(self):
        form = {
            "action": "http://example.com/login",
            "method": "post",
            "inputs": [
                {"name": "username",   "type": "text",   "value": ""},
                {"name": "password",   "type": "password","value": ""},
                {"name": "csrf_token", "type": "hidden", "value": "abc123"},
            ],
        }
        ctx = _ctx(forms=[form])
        findings = misc.CSRFCheck().run(ctx)
        assert findings == []

    def test_get_form_not_flagged(self):
        form = {
            "action": "http://example.com/search",
            "method": "get",
            "inputs": [{"name": "q", "type": "text", "value": ""}],
        }
        ctx = _ctx(forms=[form])
        findings = misc.CSRFCheck().run(ctx)
        assert findings == []

    def test_csrfmiddlewaretoken_recognized(self):
        form = {
            "action": "http://example.com/post",
            "method": "post",
            "inputs": [
                {"name": "csrfmiddlewaretoken", "type": "hidden", "value": "tok"},
                {"name": "content",             "type": "text",   "value": ""},
            ],
        }
        ctx = _ctx(forms=[form])
        findings = misc.CSRFCheck().run(ctx)
        assert findings == []


# ════════════════════════════════════════════════════════════════════════════
# SSL checks
# ════════════════════════════════════════════════════════════════════════════

class TestSSL:

    def test_http_target_with_no_https_flagged(self):
        import requests as _req
        session = MagicMock()
        session.get.side_effect = _req.exceptions.ConnectionError("no route")
        ctx = _ctx(target="http://example.com")
        ctx.session = session
        findings = misc.HTTPSCheck().run(ctx)
        assert findings
        assert any(f.severity == Severity.HIGH for f in findings)

    def test_https_target_no_finding(self):
        ctx = _ctx(target="https://example.com")
        findings = misc.HTTPSCheck().run(ctx)
        assert findings == []


# ════════════════════════════════════════════════════════════════════════════
# Error disclosure checks
# ════════════════════════════════════════════════════════════════════════════

class TestErrorDisclosure:

    def test_python_traceback_detected(self):
        ctx = _ctx(resp_text=(
            "Traceback (most recent call last):\n"
            "  File 'app.py', line 42, in view\n"
            "    result = db.execute(query)\n"
            "sqlite3.OperationalError: no such table"
        ))
        findings = misc.ErrorDisclosureCheck().run(ctx)
        assert findings
        assert "Python traceback" in findings[0].title

    def test_php_error_detected(self):
        ctx = _ctx(resp_text=(
            "<b>Warning</b>: mysql_connect(): "
            "Access denied on line <b>12</b>"
        ))
        findings = misc.ErrorDisclosureCheck().run(ctx)
        assert findings

    def test_clean_page_no_finding(self):
        ctx = _ctx(resp_text="<html><body><h1>Welcome</h1></body></html>")
        findings = misc.ErrorDisclosureCheck().run(ctx)
        assert findings == []


# ════════════════════════════════════════════════════════════════════════════
# ScanResult aggregation
# ════════════════════════════════════════════════════════════════════════════

class TestScanResult:

    def _make_result(self, severities):
        result = ScanResult(target="http://x.com", started_at="2024-01-01")
        result.findings = [
            Finding(
                title="T", severity=s, url="http://x.com",
                description="d", check_id="T-001"
            )
            for s in severities
        ]
        return result

    def test_risk_score_sum(self):
        r = self._make_result([Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM])
        assert r.risk_score == 10 + 7 + 4

    def test_risk_label_critical(self):
        r = self._make_result([Severity.CRITICAL] * 4)
        assert r.risk_label == "Critical"

    def test_risk_label_clean(self):
        r = self._make_result([])
        assert r.risk_label == "Clean"

    def test_count_by_severity(self):
        r = self._make_result([
            Severity.CRITICAL, Severity.CRITICAL,
            Severity.HIGH, Severity.MEDIUM,
        ])
        assert r.count(Severity.CRITICAL) == 2
        assert r.count(Severity.HIGH)     == 1
        assert r.count(Severity.LOW)      == 0
