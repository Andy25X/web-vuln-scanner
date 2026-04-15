import os

REQUEST_TIMEOUT   = int(os.getenv("SCANNER_TIMEOUT", "10"))
USER_AGENT        = os.getenv(
    "SCANNER_UA",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
MAX_REDIRECTS     = int(os.getenv("SCANNER_MAX_REDIRECTS", "5"))
VERIFY_SSL        = os.getenv("SCANNER_VERIFY_SSL", "true").lower() == "true"
MAX_PAGES         = int(os.getenv("SCANNER_MAX_PAGES", "50"))
MAX_DEPTH         = int(os.getenv("SCANNER_MAX_DEPTH", "3"))
THREADS           = int(os.getenv("SCANNER_THREADS", "10"))
REQUEST_DELAY     = float(os.getenv("SCANNER_DELAY", "0.1"))
MAX_PAYLOADS      = int(os.getenv("SCANNER_MAX_PAYLOADS", "5"))
MAX_DIR_PROBES    = int(os.getenv("SCANNER_MAX_DIR_PROBES", "100"))
OUTPUT_DIR        = os.getenv("SCANNER_OUTPUT_DIR", ".")