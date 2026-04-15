"""
main.py — CLI entry point for the web vulnerability scanner.

Usage examples:
  python main.py http://testphp.vulnweb.com
  python main.py https://example.com --output html
  python main.py http://localhost:8080 --no-crawl --threads 5
  python main.py http://target.com --output both --output-dir ./reports

IMPORTANT: Only scan systems you own or have explicit permission to test.
"""
import os
import argparse
import logging
import sys
from pathlib import Path

import config
from scanner.runner import run_scan, save_report, to_html, to_json
from scanner.checks.base import Severity


def _setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level   = level,
        format  = "%(asctime)s  %(levelname)-8s  %(message)s",
        datefmt = "%H:%M:%S",
    )
    # Suppress noisy libraries
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("requests").setLevel(logging.WARNING)


def _print_summary(result) -> None:
    """Print a color-coded terminal summary."""
    SEV_COLORS = {
        "CRITICAL": "\033[91m",
        "HIGH":     "\033[93m",
        "MEDIUM":   "\033[33m",
        "LOW":      "\033[36m",
        "INFO":     "\033[90m",
    }
    RESET = "\033[0m"
    BOLD  = "\033[1m"

    print(f"\n{BOLD}  Scan complete — {result.target}{RESET}")
    print(f"  Risk level: {BOLD}{result.risk_label}{RESET} (score: {result.risk_score})")
    print(f"  Crawled {result.urls_crawled} URLs, found {result.forms_found} forms\n")

    if not result.findings:
        print("  \033[92mNo vulnerabilities found.\033[0m\n")
        return

    print(f"  {len(result.findings)} findings:\n")
    for f in result.findings:
        color = SEV_COLORS.get(f.severity.value, "")
        print(f"  {color}[{f.severity.value:<8}]{RESET}  {f.title}")
        print(f"             {f.url}")
        if f.parameter:
            print(f"             param: {f.parameter}")
        print()


def main() -> int:
    parser = argparse.ArgumentParser(
        prog        = "web-vuln-scanner",
        description = "Web vulnerability scanner — OWASP Top 10 focused",
        epilog      = (
            "⚠  Only scan systems you own or have written permission to test.\n"
            "   Unauthorized scanning may violate computer crime laws."
        ),
    )

    parser.add_argument(
        "target",
        help = "Target URL to scan (e.g. http://testphp.vulnweb.com)",
    )
    parser.add_argument(
        "--output", "-o",
        choices = ["terminal", "html", "json", "both"],
        default = "both",
        help    = "Output format (default: both)",
    )
    parser.add_argument(
        "--output-dir", "-d",
        default = config.OUTPUT_DIR,
        help    = "Directory for report files (default: current dir)",
    )
    parser.add_argument(
        "--no-crawl",
        action  = "store_true",
        help    = "Skip crawling — only test the base URL",
    )
    parser.add_argument(
        "--threads", "-t",
        type    = int,
        default = config.THREADS,
        help    = f"Concurrent check threads (default: {config.THREADS})",
    )
    parser.add_argument(
        "--timeout",
        type    = int,
        default = config.REQUEST_TIMEOUT,
        help    = f"Request timeout in seconds (default: {config.REQUEST_TIMEOUT})",
    )
    parser.add_argument(
        "--no-ssl-verify",
        action  = "store_true",
        help    = "Disable SSL certificate verification (for lab/self-signed certs)",
    )
    parser.add_argument(
        "--verbose", "-v",
        action  = "store_true",
        help    = "Enable debug logging",
    )

    args = parser.parse_args()

    _setup_logging(args.verbose)

    # Apply CLI overrides to config
    if args.timeout != config.REQUEST_TIMEOUT:
        config.REQUEST_TIMEOUT = args.timeout
    if args.no_ssl_verify:
        config.VERIFY_SSL = False
        import urllib3
        urllib3.disable_warnings()

    # Normalize target URL
    target = args.target.strip()
    if not target.startswith(("http://", "https://")):
        target = "http://" + target

    # Run the scan
    result = run_scan(
        target     = target,
        threads    = args.threads,
        skip_crawl = args.no_crawl,
    )

    # Output
    output = args.output
    Path(args.output_dir).mkdir(parents=True, exist_ok=True)

    if output in ("terminal", "both") or output == "terminal":
        _print_summary(result)

    if output in ("html", "both"):
        html_path, json_path = save_report(result, args.output_dir)
        print(f"  HTML report → {html_path}")
        if output == "both":
            print(f"  JSON report → {json_path}")
    elif output == "json":
        _, json_path = save_report(result, args.output_dir)
        print(f"  JSON report → {json_path}")

    if output == "terminal":
        pass  # already printed above

    # Exit code 1 if CRITICAL findings present (useful for CI pipelines)
    if result.count(Severity.CRITICAL) > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

