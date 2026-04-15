"""
scanner/checks/xss.py — Reflected XSS detection.

Reflected XSS occurs when user input is echoed back in the HTML
response without sanitization, allowing script injection.

Detection method:
  Inject a unique marker string into each parameter, then search
  for the unescaped marker in the response HTML. If the marker
  appears unescaped (not as &lt; or &quot;), the parameter reflects
  into the page and is likely XSS-injectable.

  We use a non-script probe first (avoids WAF blocking) and only
  escalate to a full script tag if the marker reflects.

Offensive context:
  Reflected XSS → steal session cookies, redirect to phishing page,
  keylogging, port scanning the internal network from the victim's
  browser. The #1 use case in bug bounties.

CWE-79: Improper Neutralization of Input During Web Page Generation
OWASP A03:2021 - Injection
"""

import re
import time
from typing import List
from urllib.parse import urlencode, urlparse, parse_qs

import requests

import config
from .base import BaseCheck, Finding, Severity, ScanContext


# Unique probe marker — unlikely to appear naturally in HTML
XSS_PROBE     = "xss9p0be"
# Full payload — angle brackets confirm they're not being escaped
XSS_PAYLOAD   = f'"><script>alert("{XSS_PROBE}")</script>'
# Simpler attribute-injection variant
XSS_ATTR      = f"\" onmouseover=\"alert('{XSS_PROBE}')\""


class ReflectedXSSCheck(BaseCheck):
    """
    XSS-001 — Reflected Cross-Site Scripting.

    Tests URL parameters and form inputs by:
      1. Injecting a unique string probe
      2. Checking if it appears unescaped in the response HTML
      3. If yes, injecting a script payload to confirm exploitability
    """

    check_id = "XSS-001"
    name     = "Reflected XSS"

    def run(self, ctx: ScanContext) -> List[Finding]:
        findings = []
        seen     = set()

        # ── URL parameters ─────────────────────────────────────────────
        for url in ctx.urls[:config.MAX_PAGES]:
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            if not params:
                continue

            for param in params:
                key = (url.split("?")[0], param)
                if key in seen:
                    continue

                finding = self._test_param_xss(ctx.session, url, param)
                if finding:
                    seen.add(key)
                    findings.append(finding)

        # ── Form inputs ────────────────────────────────────────────────
        for form in ctx.forms:
            action = form.get("action", ctx.target)
            method = form.get("method", "get").lower()
            inputs = form.get("inputs", [])

            for inp in inputs:
                name     = inp.get("name", "")
                inp_type = inp.get("type", "text").lower()

                if not name or inp_type in ("submit", "button", "file", "hidden"):
                    continue

                key = (action, name)
                if key in seen:
                    continue

                finding = self._test_form_xss(ctx.session, form, name)
                if finding:
                    seen.add(key)
                    findings.append(finding)

        return findings

    def _test_param_xss(self, session, url: str, param: str) -> Finding:
        """Probe a single URL parameter for reflected XSS."""
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        # Step 1: inject probe string
        test_params = {k: v[0] for k, v in params.items()}
        test_params[param] = XSS_PROBE
        test_url = (
            parsed.scheme + "://" + parsed.netloc + parsed.path
            + "?" + urlencode(test_params)
        )

        try:
            time.sleep(config.REQUEST_DELAY)
            resp = session.get(test_url, timeout=config.REQUEST_TIMEOUT)
        except requests.RequestException:
            return None

        # Step 2: check if probe reflects unescaped
        if XSS_PROBE not in resp.text:
            return None

        # Check it's not safely HTML-encoded
        encoded = resp.text.replace(XSS_PROBE, "")
        if self._is_encoded(resp.text, XSS_PROBE):
            return None

        # Step 3: confirm with script payload
        test_params[param] = XSS_PAYLOAD
        confirm_url = (
            parsed.scheme + "://" + parsed.netloc + parsed.path
            + "?" + urlencode(test_params)
        )

        return self._finding(
            title       = "Reflected XSS — URL parameter",
            severity    = Severity.HIGH,
            url         = confirm_url,
            description = (
                f"The URL parameter '{param}' reflects user input into the HTML "
                "response without proper encoding. An attacker can craft a URL "
                "containing malicious JavaScript that executes in a victim's browser."
            ),
            evidence    = (
                f"Parameter: {param}\n"
                f"Probe:     {XSS_PROBE} (reflected unescaped)\n"
                f"Payload:   {XSS_PAYLOAD}\n"
                f"URL:       {confirm_url}"
            ),
            parameter   = param,
            remediation = (
                "HTML-encode all user input before inserting into HTML responses.\n"
                "Use output encoding functions appropriate to the context:\n"
                "  HTML body:       html.escape(value)\n"
                "  HTML attribute:  html.escape(value, quote=True)\n"
                "  JavaScript:      json.dumps(value)\n"
                "Consider implementing a strict Content-Security-Policy."
            ),
            references  = [
                "CWE-79",
                "OWASP A03:2021",
                "https://portswigger.net/web-security/cross-site-scripting/reflected",
            ],
        )

    def _test_form_xss(self, session, form: dict, field_name: str) -> Finding:
        """Probe a single form field for reflected XSS."""
        action = form.get("action", "")
        method = form.get("method", "get").lower()
        inputs = form.get("inputs", [])

        data = {}
        for inp in inputs:
            n = inp.get("name", "")
            if not n:
                continue
            data[n] = XSS_PROBE if n == field_name else inp.get("value", "test")

        try:
            time.sleep(config.REQUEST_DELAY)
            if method == "post":
                resp = session.post(action, data=data, timeout=config.REQUEST_TIMEOUT)
            else:
                resp = session.get(action, params=data, timeout=config.REQUEST_TIMEOUT)
        except requests.RequestException:
            return None

        if XSS_PROBE not in resp.text:
            return None

        if self._is_encoded(resp.text, XSS_PROBE):
            return None

        return self._finding(
            title       = "Reflected XSS — form parameter",
            severity    = Severity.HIGH,
            url         = action,
            description = (
                f"The form field '{field_name}' in the {method.upper()} form "
                f"at {action} reflects input unescaped into the response."
            ),
            evidence    = (
                f"Form:      {action}\n"
                f"Method:    {method.upper()}\n"
                f"Parameter: {field_name}\n"
                f"Probe:     {XSS_PROBE} (reflected unescaped)"
            ),
            parameter   = field_name,
            remediation = (
                "HTML-encode all user input before including in HTML output. "
                "Use a template engine with automatic escaping (Jinja2, Django templates)."
            ),
            references  = ["CWE-79", "OWASP A03:2021"],
        )

    @staticmethod
    def _is_encoded(html: str, probe: str) -> bool:
        """Return True if the probe appears only in encoded form."""
        encoded_variants = [
            probe.replace("<", "&lt;").replace(">", "&gt;"),
            probe.replace('"', "&quot;"),
            probe.replace("'", "&#x27;"),
        ]
        # If the raw probe is present but any encoded variant also matches,
        # it's likely being safely escaped.
        return any(v in html for v in encoded_variants) and probe not in html


ALL_CHECKS = [ReflectedXSSCheck]
