"""
scanner/http.py — Shared HTTP session with fingerprinting.
scanner/crawler.py — Discovers URLs and forms from a target.
"""

import logging
import time
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlparse, urldefrag

import requests
from bs4 import BeautifulSoup

import config

log = logging.getLogger(__name__)


# ════════════════════════════════════════════════════════════════════════════
# HTTP SESSION
# ════════════════════════════════════════════════════════════════════════════

def make_session() -> requests.Session:
    """
    Create a configured requests.Session for the scan.

    Uses a persistent session so cookies (session tokens) are
    maintained across requests — important for scanning
    authenticated pages and testing CSRF.
    """
    session = requests.Session()
    session.headers.update({"User-Agent": config.USER_AGENT})
    session.max_redirects = config.MAX_REDIRECTS
    session.verify = config.VERIFY_SSL
    return session


def fingerprint(session: requests.Session, url: str) -> Dict:
    """
    Collect basic server information from the initial response.

    Returns a dict with:
        status_code   : HTTP status
        server        : Server header value
        powered_by    : X-Powered-By value
        content_type  : Content-Type header
        title         : HTML page title
        technologies  : list of detected technologies
    """
    info = {
        "status_code":  None,
        "server":       "",
        "powered_by":   "",
        "content_type": "",
        "title":        "",
        "technologies": [],
    }

    try:
        resp = session.get(url, timeout=config.REQUEST_TIMEOUT)
        info["status_code"]  = resp.status_code
        info["server"]       = resp.headers.get("Server", "")
        info["powered_by"]   = resp.headers.get("X-Powered-By", "")
        info["content_type"] = resp.headers.get("Content-Type", "")

        soup = BeautifulSoup(resp.text, "html.parser")
        title_tag = soup.find("title")
        if title_tag:
            info["title"] = title_tag.get_text(strip=True)

        # Technology detection from headers and meta tags
        techs = []
        if "WordPress" in resp.text[:2000]:
            techs.append("WordPress")
        if "wp-content" in resp.text:
            techs.append("WordPress")
        if "Joomla" in resp.text[:2000]:
            techs.append("Joomla")
        if "Django" in resp.headers.get("Server", ""):
            techs.append("Django")
        generator = soup.find("meta", {"name": "generator"})
        if generator:
            techs.append(generator.get("content", ""))

        info["technologies"] = list(set(filter(None, techs)))

    except requests.RequestException as e:
        log.warning("Fingerprint failed for %s: %s", url, e)

    return info


# ════════════════════════════════════════════════════════════════════════════
# CRAWLER
# ════════════════════════════════════════════════════════════════════════════

def crawl(
    session:    requests.Session,
    start_url:  str,
    max_pages:  int = None,
    max_depth:  int = None,
) -> tuple:
  
    """
    Crawl the target site starting from start_url.

    Discovers:
      - Internal URLs (same hostname)
      - HTML forms with their action, method, and input fields

    Returns:
        urls       : list of discovered URLs
        forms      : list of form dicts
        responses  : dict mapping url → requests.Response
    """
    if max_pages is None:
        max_pages = config.MAX_PAGES
    if max_depth is None:
        max_depth = config.MAX_DEPTH
        
    parsed_base = urlparse(start_url)
    base_domain = parsed_base.netloc

    visited:   set         = set()
    queue:     List[tuple] = [(start_url, 0)]   # (url, depth)
    urls:      List[str]   = []
    forms:     List[dict]  = []
    responses: Dict        = {}

    while queue and len(visited) < max_pages:
        url, depth = queue.pop(0)

        # Normalize URL (remove fragment)
        url, _ = urldefrag(url)
        if url in visited:
            continue

        visited.add(url)
        log.debug("Crawling: %s (depth=%d)", url, depth)

        try:
            time.sleep(config.REQUEST_DELAY)
            resp = session.get(url, timeout=config.REQUEST_TIMEOUT)
        except requests.RequestException as e:
            log.debug("Failed to fetch %s: %s", url, e)
            continue

        urls.append(url)
        responses[url] = resp

        # Only parse HTML responses
        content_type = resp.headers.get("Content-Type", "")
        if "text/html" not in content_type:
            continue

        soup = BeautifulSoup(resp.text, "html.parser")

        # ── Discover links ─────────────────────────────────────────────
        if depth < max_depth:
            for tag in soup.find_all("a", href=True):
                href = tag["href"].strip()
                if not href or href.startswith("#") or href.startswith("mailto:"):
                    continue

                absolute = urljoin(url, href)
                parsed   = urlparse(absolute)

                # Only follow same-domain links
                if parsed.netloc != base_domain:
                    continue

                # Skip non-HTML resources
                path = parsed.path.lower()
                if any(path.endswith(ext) for ext in (
                    ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".svg",
                    ".css", ".js", ".ico", ".woff", ".woff2", ".ttf",
                    ".zip", ".tar", ".gz", ".mp4", ".mp3",
                )):
                    continue

                clean = absolute.split("#")[0]
                if clean not in visited:
                    queue.append((clean, depth + 1))

        # ── Discover forms ─────────────────────────────────────────────
        for form_tag in soup.find_all("form"):
            action = form_tag.get("action", url)
            action = urljoin(url, action)   # resolve relative actions

            method = form_tag.get("method", "get").lower()

            inputs = []
            for inp in form_tag.find_all(["input", "textarea", "select"]):
                name     = inp.get("name", "")
                inp_type = inp.get("type", "text").lower()
                value    = inp.get("value", "")

                inputs.append({
                    "name":  name,
                    "type":  inp_type,
                    "value": value,
                })

            forms.append({
                "action": action,
                "method": method,
                "inputs": inputs,
                "source_url": url,
            })

    log.info("Crawled %d pages, found %d forms", len(urls), len(forms))
    return urls, forms, responses
