"""
scanner/runner.py — Orchestrates the full scan pipeline.
scanner/reporter.py — Generates HTML and JSON reports.
"""

import importlib
import json
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse

from .checks.base import Finding, Severity, ScanContext
from .http import make_session, fingerprint, crawl

log = logging.getLogger(__name__)

# ── Check module registry ─────────────────────────────────────────────────────

CHECK_MODULES = [
    "scanner.checks.headers",
    "scanner.checks.sqli",
    "scanner.checks.xss",
    "scanner.checks.dirs",
    "scanner.checks.misc",
]


# ════════════════════════════════════════════════════════════════════════════
# SCAN RESULT
# ════════════════════════════════════════════════════════════════════════════

@dataclass
class ScanResult:
    target:       str
    started_at:   str
    finished_at:  str               = ""
    fingerprint:  Dict              = field(default_factory=dict)
    findings:     List[Finding]     = field(default_factory=list)
    urls_crawled: int               = 0
    forms_found:  int               = 0

    @property
    def risk_score(self) -> int:
        return sum(f.severity.score() for f in self.findings)

    @property
    def risk_label(self) -> str:
        s = self.risk_score
        if s >= 30:  return "Critical"
        if s >= 15:  return "High"
        if s >= 5:   return "Medium"
        if s > 0:    return "Low"
        return "Clean"

    def by_severity(self) -> Dict[str, List[Finding]]:
        groups = {s.value: [] for s in Severity}
        for f in self.findings:
            groups[f.severity.value].append(f)
        return groups

    def count(self, severity: Severity) -> int:
        return sum(1 for f in self.findings if f.severity == severity)


# ════════════════════════════════════════════════════════════════════════════
# RUNNER
# ════════════════════════════════════════════════════════════════════════════

def _load_checks() -> list:
    checks = []
    for module_name in CHECK_MODULES:
        try:
            mod = importlib.import_module(module_name)
            checks.extend(getattr(mod, "ALL_CHECKS", []))
        except ImportError as e:
            log.warning("Could not load check module '%s': %s", module_name, e)
    return checks


def run_scan(
    target:         str,
    threads:        int            = 10,
    skip_crawl:     bool           = False,
    categories:     Optional[List[str]] = None,
) -> ScanResult:
    """
    Run a full vulnerability scan against the target URL.

    Pipeline:
        1. Create HTTP session
        2. Fingerprint the target
        3. Crawl for URLs and forms
        4. Run all checks concurrently via ThreadPoolExecutor
        5. Aggregate and return results

    Args:
        target:     The base URL to scan (e.g. http://testphp.vulnweb.com)
        threads:    Number of concurrent check threads
        skip_crawl: If True, only test the base URL (faster but less thorough)
        categories: If set, only run checks matching these category names
    """
    result = ScanResult(
        target     = target,
        started_at = datetime.now().isoformat(),
    )

    session = make_session()

    # ── 1. Fingerprint ────────────────────────────────────────────────
    log.info("Fingerprinting %s...", target)
    result.fingerprint = fingerprint(session, target)
    log.info("Server: %s | Title: %s",
             result.fingerprint.get("server", "?"),
             result.fingerprint.get("title", "?"))

    # ── 2. Crawl ──────────────────────────────────────────────────────
    if skip_crawl:
        urls, forms, responses = [target], [], {}
        try:
            import requests as _req
            resp = session.get(target, timeout=10)
            responses[target] = resp
        except Exception:
            pass
    else:
        log.info("Crawling %s...", target)
        urls, forms, responses = crawl(session, target)

    result.urls_crawled = len(urls)
    result.forms_found  = len(forms)
    log.info("Found %d URLs, %d forms", len(urls), len(forms))

    # ── 3. Build scan context ─────────────────────────────────────────
    ctx = ScanContext(
        target    = target,
        session   = session,
        urls      = urls,
        forms     = forms,
        responses = responses,
    )

    # ── 4. Run checks concurrently ────────────────────────────────────
    check_classes = _load_checks()
    log.info("Running %d checks...", len(check_classes))

    all_findings: List[Finding] = []

    with ThreadPoolExecutor(max_workers=threads) as pool:
        future_to_check = {
            pool.submit(_run_check, cls, ctx): cls
            for cls in check_classes
        }

        for future in as_completed(future_to_check):
            cls      = future_to_check[future]
            try:
                findings = future.result()
                if findings:
                    log.info("[%s] %d finding(s)", cls.check_id, len(findings))
                all_findings.extend(findings)
            except Exception as e:
                log.error("Check %s failed: %s", cls.check_id, e)

    # Sort: CRITICAL first, then by URL
    sev_order = {s.value: i for i, s in enumerate(Severity)}
    all_findings.sort(key=lambda f: (sev_order.get(f.severity.value, 99), f.url))

    result.findings    = all_findings
    result.finished_at = datetime.now().isoformat()

    log.info("Scan complete. %d findings. Risk: %s (%d)",
             len(all_findings), result.risk_label, result.risk_score)

    return result


def _run_check(check_cls, ctx: ScanContext) -> List[Finding]:
    """Run a single check class and return its findings."""
    instance = check_cls()
    try:
        return instance.run(ctx) or []
    except Exception as e:
        log.debug("Check %s raised %s: %s", check_cls.check_id, type(e).__name__, e)
        return []


# ════════════════════════════════════════════════════════════════════════════
# REPORTER
# ════════════════════════════════════════════════════════════════════════════

_CSS = """
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#0d1117;--surface:#161b22;--surface2:#1c2128;
  --border:#21262d;--border2:#30363d;
  --text:#e6edf3;--muted:#8b949e;--faint:#6e7681;
  --green:#3fb950;--red:#f85149;--amber:#e3b341;
  --blue:#388bfd;--orange:#ff7b72;
  --r:6px;--rl:10px;
}
body{background:var(--bg);color:var(--text);
  font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
  font-size:14px;line-height:1.6}
.wrap{max-width:980px;margin:0 auto;padding:2rem 1.5rem 4rem}
h1{font-size:1.25rem;font-weight:600;margin-bottom:.25rem}
.meta{font-size:.75rem;color:var(--muted);margin-bottom:2rem}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));
  gap:10px;margin-bottom:2rem}
.card{background:var(--surface);border:1px solid var(--border);
  border-radius:var(--rl);padding:.9rem 1.1rem}
.card-label{font-size:.65rem;color:var(--muted);text-transform:uppercase;
  letter-spacing:.09em;margin-bottom:5px}
.card-value{font-size:1.5rem;font-weight:700}
.c-red{color:var(--red)}.c-orange{color:var(--orange)}
.c-amber{color:var(--amber)}.c-green{color:var(--green)}
.c-blue{color:var(--blue)}.c-muted{color:var(--muted)}
.fingerprint{background:var(--surface);border:1px solid var(--border);
  border-radius:var(--rl);padding:1rem 1.25rem;margin-bottom:2rem;
  font-size:.82rem}
.fp-grid{display:grid;grid-template-columns:120px 1fr;gap:4px 12px}
.fp-key{color:var(--muted)}.fp-val{color:var(--text);font-family:monospace}
.risk-badge{display:inline-block;padding:3px 10px;border-radius:12px;
  font-size:.75rem;font-weight:700}
.risk-Critical{background:#1a0505;color:var(--red);border:1px solid #4b1015}
.risk-High    {background:#1a1005;color:var(--orange);border:1px solid #4b2510}
.risk-Medium  {background:#1e1507;color:var(--amber);border:1px solid #4b3015}
.risk-Low     {background:#111820;color:var(--blue);border:1px solid #1a3050}
.risk-Clean   {background:#0d2418;color:var(--green);border:1px solid #1a4731}
.section{margin-bottom:2rem}
.section-title{font-size:.68rem;font-weight:700;text-transform:uppercase;
  letter-spacing:.1em;color:var(--muted);border-bottom:1px solid var(--border);
  padding-bottom:.5rem;margin-bottom:1rem}
.finding{background:var(--surface);border:1px solid var(--border);
  border-radius:var(--r);margin-bottom:8px;overflow:hidden}
.finding:hover{border-color:var(--border2)}
.finding-header{display:flex;align-items:center;gap:10px;
  padding:.65rem 1rem;cursor:pointer}
.finding-title{font-size:.88rem;font-weight:500;flex:1}
.finding-url{font-size:.72rem;color:var(--muted);font-family:monospace;
  flex-shrink:0;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.badge{font-size:.62rem;font-weight:700;padding:2px 8px;
  border-radius:12px;flex-shrink:0;text-transform:uppercase}
.sev-CRITICAL{background:#1a0505;color:var(--red);border:1px solid #4b1015}
.sev-HIGH    {background:#1a1005;color:var(--orange);border:1px solid #4b2510}
.sev-MEDIUM  {background:#1e1507;color:var(--amber);border:1px solid #4b3015}
.sev-LOW     {background:#111820;color:var(--blue);border:1px solid #1a3050}
.sev-INFO    {background:var(--surface2);color:var(--faint);border:1px solid var(--border)}
.finding-body{padding:0 1rem 1rem;border-top:1px solid var(--border)}
.finding-desc{font-size:.83rem;color:var(--muted);margin-top:.75rem;line-height:1.55}
.evidence{margin-top:.75rem;background:#0d1117;border-left:3px solid var(--amber);
  border-radius:0 var(--r) var(--r) 0;padding:.7rem 1rem}
.evidence-label{font-size:.62rem;font-weight:700;text-transform:uppercase;
  letter-spacing:.09em;color:var(--amber);margin-bottom:4px}
.evidence-text{font-family:monospace;font-size:.76rem;white-space:pre-wrap;color:#c9d1d9}
.remediation{margin-top:.75rem;background:#0d1117;border-left:3px solid var(--blue);
  border-radius:0 var(--r) var(--r) 0;padding:.7rem 1rem}
.rem-label{font-size:.62rem;font-weight:700;text-transform:uppercase;
  letter-spacing:.09em;color:var(--blue);margin-bottom:4px}
.rem-text{font-family:monospace;font-size:.76rem;white-space:pre-wrap;color:#c9d1d9}
.refs{margin-top:.6rem;display:flex;flex-wrap:wrap;gap:5px}
.ref-tag{font-size:.68rem;padding:1px 8px;border-radius:12px;
  background:#111820;color:var(--blue);border:1px solid #1a3050}
.clean-msg{text-align:center;padding:2rem;color:var(--muted);font-size:.9rem}
@media print{
  body{background:#fff;color:#1f2328}
  .card,.finding,.fingerprint{background:#f6f8fa;border-color:#d0d7de}
  details .finding-body{display:block!important}
  @page{margin:1.5cm;size:A4}
}
"""


def _esc(s: str) -> str:
    return str(s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _sev_badge(sev: Severity) -> str:
    return f'<span class="badge sev-{sev.value}">{sev.value}</span>'


def _finding_html(f: Finding) -> str:
    body = f'<div class="finding-body">'
    body += f'<div class="finding-desc">{_esc(f.description)}</div>'

    if f.evidence:
        body += (
            '<div class="evidence">'
            '<div class="evidence-label">Evidence</div>'
            f'<div class="evidence-text">{_esc(f.evidence)}</div>'
            '</div>'
        )
    if f.remediation:
        body += (
            '<div class="remediation">'
            '<div class="rem-label">Remediation</div>'
            f'<div class="rem-text">{_esc(f.remediation)}</div>'
            '</div>'
        )
    if f.references:
        tags = "".join(f'<span class="ref-tag">{_esc(r)}</span>' for r in f.references)
        body += f'<div class="refs">{tags}</div>'

    body += '</div>'

    header = (
        f'<div class="finding-header">'
        f'{_sev_badge(f.severity)}'
        f'<span class="finding-title">{_esc(f.title)}</span>'
        f'<span class="finding-url" title="{_esc(f.url)}">{_esc(f.url)}</span>'
        f'</div>'
    )

    return f'<details open class="finding">{header}{body}</details>'


def to_html(result: ScanResult) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Stat cards
    cards = f"""
    <div class="cards">
      <div class="card">
        <div class="card-label">Risk level</div>
        <div class="card-value">
          <span class="risk-badge risk-{result.risk_label}">{result.risk_label}</span>
        </div>
      </div>
      <div class="card">
        <div class="card-label">Critical</div>
        <div class="card-value c-red">{result.count(Severity.CRITICAL)}</div>
      </div>
      <div class="card">
        <div class="card-label">High</div>
        <div class="card-value c-orange">{result.count(Severity.HIGH)}</div>
      </div>
      <div class="card">
        <div class="card-label">Medium</div>
        <div class="card-value c-amber">{result.count(Severity.MEDIUM)}</div>
      </div>
      <div class="card">
        <div class="card-label">Low / Info</div>
        <div class="card-value c-muted">
          {result.count(Severity.LOW) + result.count(Severity.INFO)}
        </div>
      </div>
      <div class="card">
        <div class="card-label">URLs crawled</div>
        <div class="card-value c-blue">{result.urls_crawled}</div>
      </div>
    </div>"""

    # Fingerprint
    fp = result.fingerprint
    fp_html = f"""
    <div class="fingerprint">
      <div class="fp-grid">
        <span class="fp-key">Target</span>
          <span class="fp-val">{_esc(result.target)}</span>
        <span class="fp-key">Title</span>
          <span class="fp-val">{_esc(fp.get('title','—'))}</span>
        <span class="fp-key">Server</span>
          <span class="fp-val">{_esc(fp.get('server','—'))}</span>
        <span class="fp-key">Powered-By</span>
          <span class="fp-val">{_esc(fp.get('powered_by','—'))}</span>
        <span class="fp-key">Technologies</span>
          <span class="fp-val">{_esc(', '.join(fp.get('technologies',[])) or '—')}</span>
        <span class="fp-key">Forms found</span>
          <span class="fp-val">{result.forms_found}</span>
        <span class="fp-key">Scanned at</span>
          <span class="fp-val">{result.started_at[:19].replace('T',' ')}</span>
      </div>
    </div>"""

    # Findings by severity
    findings_html = ""
    for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
                Severity.LOW, Severity.INFO]:
        group = [f for f in result.findings if f.severity == sev]
        if not group:
            continue
        items = "".join(_finding_html(f) for f in group)
        findings_html += f"""
        <div class="section">
          <div class="section-title">{sev.value} ({len(group)})</div>
          {items}
        </div>"""

    if not result.findings:
        findings_html = (
            '<div class="clean-msg">'
            'No vulnerabilities detected. '
            'This does not guarantee the application is secure — '
            'manual testing is always recommended.'
            '</div>'
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Scan Report — {_esc(result.target)}</title>
<style>{_CSS}</style>
</head>
<body>
<div class="wrap">
  <h1>Web Vulnerability Scan Report</h1>
  <div class="meta">
    {_esc(result.target)} &nbsp;·&nbsp; {now}
  </div>
  {cards}
  {fp_html}
  {findings_html}
</div>
</body>
</html>"""


def to_json(result: ScanResult, indent: int = 2) -> str:
    data = {
        "target":       result.target,
        "started_at":   result.started_at,
        "finished_at":  result.finished_at,
        "risk_score":   result.risk_score,
        "risk_label":   result.risk_label,
        "urls_crawled": result.urls_crawled,
        "forms_found":  result.forms_found,
        "fingerprint":  result.fingerprint,
        "findings": [
            {
                "check_id":    f.check_id,
                "title":       f.title,
                "severity":    f.severity.value,
                "url":         f.url,
                "parameter":   f.parameter,
                "description": f.description,
                "evidence":    f.evidence,
                "remediation": f.remediation,
                "references":  f.references,
            }
            for f in result.findings
        ],
    }
    return json.dumps(data, indent=indent)


def save_report(result: ScanResult, output_dir: str = ".") -> tuple:
    """Save HTML and JSON reports. Returns (html_path, json_path)."""
    host     = urlparse(result.target).netloc.replace(":", "_")
    ts       = datetime.now().strftime("%Y%m%d_%H%M%S")
    base     = Path(output_dir) / f"scan_{host}_{ts}"

    html_path = str(base) + ".html"
    json_path = str(base) + ".json"

    Path(html_path).write_text(to_html(result))
    Path(json_path).write_text(to_json(result))

    return html_path, json_path
