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
# one of these common entry paths (tried relative to the site root).
FALLBACK_PATHS = ["/login", "/b2b", "/shop", "/order", "/wholesale", "/dealer", "/portal"]

# Words that, in a link's href or anchor text, suggest it leads to the B2B
# portal entry page (e.g. fyrongroup: /en-gb/business/b2b-portal).
PORTAL_KEYWORDS = ["b2b", "portal", "login", "webshop", "wholesale",
                   "dealer", "trade", "ordering", "order-online", "b2b-portal"]

# Cap total page fetches so we stay well within the serverless time limit.
MAX_PAGE_FETCHES = 10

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


ANCHOR_RE = re.compile(r'<a\b[^>]*?href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
                        re.IGNORECASE | re.DOTALL)


def candidate_links(html, page_url):
    """From a page's HTML, return same-host URLs whose href or anchor text
    looks like a B2B / portal entry point, most-promising first."""
    host = urllib.parse.urlparse(page_url).netloc
    seen, out = set(), []
    for href, text in ANCHOR_RE.findall(html):
        if href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue
        absu = urllib.parse.urljoin(page_url, href)
        p = urllib.parse.urlparse(absu)
        if p.scheme not in ("http", "https") or p.netloc != host:
            continue
        hay = (href + " " + re.sub(r"<[^>]+>", " ", text)).lower()
        if not any(k in hay for k in PORTAL_KEYWORDS):
            continue
        absu = absu.split("#")[0]
        if absu in seen:
            continue
        seen.add(absu)
        # Prefer the most specific signal ("b2b-portal" > generic "order").
        score = sum(2 if k in ("b2b", "portal", "b2b-portal") else 1
                    for k in PORTAL_KEYWORDS if k in hay)
        out.append((score, absu))
    out.sort(key=lambda x: -x[0])
    return [u for _, u in out]


def detect(url):
    """Core detection. Returns the full result dict."""
    if not url.startswith("http"):
        url = "https://" + url
    base = url.rstrip("/")
    root = "{0}://{1}".format(*urllib.parse.urlparse(base)[:2])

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
    # Start with the given page, then follow B2B-ish internal links found on
    # it, then guessed root paths — capped at MAX_PAGE_FETCHES total.
    slug = None
    queue = [base]
    queued = {base}
    homepage_scanned = False

    while queue and len(result["checked_paths"]) < MAX_PAGE_FETCHES:
        target = queue.pop(0)
        result["checked_paths"].append(target)
        status, html = fetch(target, timeout=12)
        if status == 0 and target == base:
            result["errors"].append(f"could not fetch {target}")
        if not html:
            continue
        if any(t in html.lower() for t in TWEAKWISE_TOKENS):
            result["tweakwise_detected"] = True

        m = LINK_RE.search(html)
        if m:
            slug = m.group(1)
            result["evidence"].append(
                f"link:{PORTAL_HOST}/{slug}/ found on {target}"
            )
            break

        # Only expand the frontier from the first (entry) page.
        if not homepage_scanned:
            homepage_scanned = True
            for u in candidate_links(html, target):
                if u not in queued:
                    queued.add(u)
                    queue.append(u)
            for path in FALLBACK_PATHS:
                u = root + path
                if u not in queued:
                    queued.add(u)
                    queue.append(u)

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
