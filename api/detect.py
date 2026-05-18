"""
App4Sales Integration Detector — standalone Vercel serverless API.

Given any website URL, determines whether that company uses the App4Sales /
Portal4Sales hosted B2B ordering portal (product "Core-portal" by Orisha),
extracts the tenant slug, and verifies it live against the hosted portal.

Stdlib-only (no requirements). Endpoint: GET /api/detect?url=<website>
"""

from http.server import BaseHTTPRequestHandler
import json
import re
import ssl
import urllib.request
import urllib.parse
import urllib.error
import datetime

PORTAL_HOST = "shop.app4sales.net"

# Hosted-portal link as it appears on a customer's own site, e.g.
# https://shop.app4sales.net/fyrongroup/login.html  -> slug "fyrongroup".
# The slug is a per-tenant identifier and is NOT reliably derivable from the
# company name, so we always extract it from the live link.
LINK_RE = re.compile(r"shop\.app4sales\.net/([a-z0-9][a-z0-9_-]{1,63})/", re.IGNORECASE)

# Stable fingerprint tokens in the hosted portal page itself. We deliberately
# avoid the versioned bundle names (e.g. 1.P4SBase.v202605140856.css) which
# rotate every release; "p4sbase" (Portal4Sales) and the others are durable.
FINGERPRINTS = ['p4sbase', 'lang="xyz"', "mainviewmodel", "registrationpanel"]

# Tweakwise is the search/filtering service the portal commonly ships with —
# a useful corroborating signal, reported separately.
TWEAKWISE_TOKENS = ["tweakwise", "gateway.tweakwise.com"]

# If the portal link is not on the homepage, customers usually put it behind
# one of these common entry paths.
FALLBACK_PATHS = ["/login", "/b2b", "/shop", "/order", "/wholesale", "/dealer", "/portal"]

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")


def _ctx():
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


def fetch(url, timeout=12):
    """Fetch a URL; return (status, body). Never raises."""
    headers = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Encoding": "identity",
    }
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ctx()) as r:
            return r.status, r.read().decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception:
        return 0, ""


def detect(url):
    """Core detection. Returns the full result dict."""
    if not url.startswith("http"):
        url = "https://" + url
    base = url.rstrip("/")

    result = {
        "url": url,
        "if_app4sales_integration": "no",
        "confidence": "none",
        "platform": "App4Sales / Portal4Sales (Core-portal by Orisha)",
        "slug": None,
        "portal_url": None,
        "tweakwise_detected": False,
        "evidence": [],
        "checked_paths": [],
        "erp_note": (
            "Backend ERP integrations (Exact Online, NetSuite, SAP Business One, "
            "Microsoft Business Central, AFAS, Visma, Fortnox, Rackbeat, etc.) are "
            "server-to-server and are NOT detectable from website HTML."
        ),
        "errors": [],
        "checked_at": datetime.datetime.utcnow().isoformat() + "Z",
    }

    # --- Step 1: find the portal link on the customer's site -----------------
    slug = None
    for path in [""] + FALLBACK_PATHS:
        target = base + path
        result["checked_paths"].append(path or "/")
        status, html = fetch(target, timeout=12)
        if status == 0 and path == "":
            result["errors"].append(f"could not fetch {target}")
        if not html:
            continue
        if any(t in html.lower() for t in TWEAKWISE_TOKENS):
            result["tweakwise_detected"] = True
        m = LINK_RE.search(html)
        if m:
            slug = m.group(1)
            result["evidence"].append(
                f"link:{PORTAL_HOST}/{slug}/ found on {path or '/'}"
            )
            break

    if not slug:
        # No portal link anywhere we looked.
        return result

    # --- Step 2: verify the slug against the live hosted portal --------------
    result["slug"] = slug
    portal_url = f"https://{PORTAL_HOST}/{slug}/login.html"
    result["portal_url"] = portal_url
    status, body = fetch(portal_url, timeout=12)
    low = body.lower()
    hits = [fp for fp in FINGERPRINTS if fp in low]

    if status == 200 and hits:
        result["if_app4sales_integration"] = "yes"
        result["confidence"] = "high"
        result["evidence"].append(f"portal HTTP {status}")
        result["evidence"].append("fingerprint: " + ", ".join(hits))
    elif status == 200:
        result["if_app4sales_integration"] = "yes"
        result["confidence"] = "medium"
        result["evidence"].append(f"portal HTTP {status} (no fingerprint match)")
    else:
        # Link present but slug did not resolve — likely a renamed/dead tenant.
        result["if_app4sales_integration"] = "yes"
        result["confidence"] = "low"
        result["evidence"].append(
            f"portal HTTP {status} — link present but slug did not resolve"
        )

    return result


INFO = {
    "name": "App4Sales Integration Detector",
    "version": "1.0.0",
    "what_it_detects": (
        "Whether a website uses the App4Sales / Portal4Sales hosted B2B "
        "ordering portal, plus the tenant slug and Tweakwise usage."
    ),
    "usage": "/api/detect?url=https://a-wholesaler.com",
    "response_fields": {
        "if_app4sales_integration": "yes | no",
        "confidence": "high (link+portal+fingerprint) | medium (portal 200, no "
                      "fingerprint) | low (link found, slug did not resolve) | none",
        "slug": "per-tenant portal identifier (not derivable from company name)",
        "portal_url": "verified hosted-portal login URL",
        "tweakwise_detected": "true | false",
        "evidence": "list of signals that led to the verdict",
    },
    "limitation": "Backend ERP integrations are server-to-server and cannot be "
                  "detected from website HTML.",
}


class handler(BaseHTTPRequestHandler):
    def _json(self, code, payload):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(json.dumps(payload, indent=2).encode())

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)
        url = params.get("url", [None])[0]

        if not url:
            info = dict(INFO)
            if parsed.path not in ("/", "/api/info"):
                info["error"] = "Missing 'url' parameter"
                info["example"] = "/api/detect?url=https://stripe.com"
            self._json(200, info)
            return

        try:
            self._json(200, detect(url))
        except Exception as e:
            self._json(500, {
                "url": url,
                "if_app4sales_integration": "no",
                "confidence": "none",
                "errors": [f"{type(e).__name__}: {e}"],
            })

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
