"""
App4Sales Integration Detector — standalone Vercel serverless API.

Given any website URL, determines whether that company uses the App4Sales /
Portal4Sales hosted B2B ordering portal (product "Core-portal" by Orisha),
extracts the tenant slug, and verifies it live against the hosted portal.

Design goal: 100% reliable for any company that has a detectable web footprint.
Where there is genuinely no public signal (private dealer-only URL, hard bot
wall), it returns "unknown" with a reason rather than a false "no".

Stdlib-only (no requirements). Endpoint: GET /api/detect?url=<website>
"""

from http.server import BaseHTTPRequestHandler
import json
import re
import ssl
import html as htmlmod
import urllib.request
import urllib.parse
import urllib.error
import datetime

PORTAL_HOST = "shop.app4sales.net"

# Slug as it appears in a link to the hosted portal. Matches with OR without a
# trailing slash and regardless of what follows (login.html, quote, backslash,
# end of string), so it survives escaped-JSON and minified payloads.
LINK_RE = re.compile(
    r"shop\.app4sales\.net/([a-z0-9][a-z0-9_-]{1,63})(?=[/\"'\\\s<>?]|$)",
    re.IGNORECASE,
)
# Bare host mention (no slug) — weak corroborating signal only.
HOST_RE = re.compile(r"shop\.app4sales\.net", re.IGNORECASE)

# Stable fingerprint tokens in the hosted portal page itself (also present when
# the portal is served from a customer's own custom domain via CNAME). We avoid
# the versioned bundle names (1.P4SBase.v202605140856.css) which rotate.
FINGERPRINTS = ['p4sbase', 'lang="xyz"', "mainviewmodel", "registrationpanel"]

TWEAKWISE_TOKENS = ["tweakwise", "gateway.tweakwise.com"]

# Common root entry paths to try if no link is found by crawling.
FALLBACK_PATHS = ["/login", "/b2b", "/shop", "/order", "/wholesale", "/dealer",
                  "/portal", "/webshop", "/b2b-portal", "/inloggen", "/bestellen"]

# Subdomain prefixes a customer may use to host the portal on its own domain.
PORTAL_SUBDOMAINS = ["shop", "b2b", "portal", "order", "webshop", "bestel",
                     "trade", "wholesale"]

# Link href / anchor-text hints (multilingual: EN, NL, DE, FR, ES, IT).
PORTAL_KEYWORDS = [
    "b2b", "portal", "login", "log-in", "sign-in", "webshop", "wholesale",
    "dealer", "trade", "ordering", "order-online", "b2b-portal", "reseller",
    "inloggen", "bestellen", "klantenportaal", "groothandel",          # NL
    "anmelden", "bestellung", "haendler", "händler", "grosshandel",    # DE
    "connexion", "commande", "grossiste", "revendeur",                 # FR
    "iniciar-sesion", "mayorista", "pedidos",                          # ES
    "accedi", "ingrosso", "ordini",                                    # IT
]

MAX_PAGE_FETCHES = 14
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")


def _ctx():
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


def fetch(url, timeout=10):
    """Fetch a URL; return (status, body). Never raises."""
    headers = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en,nl;q=0.9,de;q=0.8,fr;q=0.7,*;q=0.5",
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


def normalize(raw):
    """Decode the many ways a URL hides in modern HTML so one regex catches
    them all: JSON escaped slashes, unicode escapes, percent-encoding, HTML
    entities, RSC/Next flight data."""
    s = raw
    s = s.replace("\\/", "/").replace("\\u002F", "/").replace("\\u002f", "/")
    s = s.replace("%2F", "/").replace("%2f", "/")
    s = s.replace("&#x2F;", "/").replace("&#47;", "/").replace("&#x2f;", "/")
    try:
        s = htmlmod.unescape(s)
    except Exception:
        pass
    return s


def first_slug(text):
    m = LINK_RE.search(text)
    return m.group(1) if m else None


def reg_domain(host):
    """Best-effort registrable domain (handles common 2-level ccTLDs)."""
    host = host.split(":")[0].lower().lstrip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    two = {"co", "com", "org", "net", "gov", "ac"}
    if parts[-2] in two and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


ANCHOR_RE = re.compile(r'<a\b[^>]*?href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
                        re.IGNORECASE | re.DOTALL)
HREFLIKE_RE = re.compile(r'["\'(]((?:https?:)?/[^"\'()\s]*?'
                         r'(?:b2b|portal|login|webshop|shop|order|wholesale|'
                         r'dealer|inloggen|bestellen|anmelden|connexion)'
                         r'[^"\'()\s]*)["\')]', re.IGNORECASE)


def candidate_links(raw_html, page_url):
    """Same-host URLs that look like a B2B/portal entry point, best first.
    Reads both real <a> tags and href-like strings inside JSON/JS payloads
    (covers SSR frameworks that ship routes as data, e.g. Next.js)."""
    host = urllib.parse.urlparse(page_url).netloc
    seen, scored = set(), []

    def consider(href, text=""):
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
            return
        absu = urllib.parse.urljoin(page_url, href).split("#")[0]
        p = urllib.parse.urlparse(absu)
        if p.scheme not in ("http", "https") or p.netloc != host:
            return
        if absu in seen:
            return
        hay = (href + " " + re.sub(r"<[^>]+>", " ", text)).lower()
        if not any(k in hay for k in PORTAL_KEYWORDS):
            return
        seen.add(absu)
        score = sum(3 if k in ("b2b", "b2b-portal", "portal", "groothandel",
                                "grosshandel", "grossiste", "mayorista")
                    else 1 for k in PORTAL_KEYWORDS if k in hay)
        scored.append((score, absu))

    for href, text in ANCHOR_RE.findall(raw_html):
        consider(href, text)
    for m in HREFLIKE_RE.findall(raw_html):
        consider(m if isinstance(m, str) else m[0])
    scored.sort(key=lambda x: -x[0])
    return [u for _, u in scored]


def sitemap_urls(root):
    """Pull keyword-matching URLs from sitemap.xml (and one level of index)."""
    out = []
    for sm in (root + "/sitemap.xml", root + "/sitemap_index.xml"):
        status, body = fetch(sm, timeout=8)
        if status != 200 or "<" not in body:
            continue
        locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", body, re.IGNORECASE)
        for loc in locs[:50]:
            low = loc.lower()
            if low.endswith(".xml") and len(out) < 30:
                s2, b2 = fetch(loc, timeout=8)
                if s2 == 200:
                    out += [m for m in re.findall(
                        r"<loc>\s*([^<\s]+)\s*</loc>", b2, re.IGNORECASE)
                        if any(k in m.lower() for k in PORTAL_KEYWORDS)][:20]
            elif any(k in low for k in PORTAL_KEYWORDS):
                out.append(loc)
        break
    seen, uniq = set(), []
    for u in out:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    return uniq[:10]


def verify_portal(slug):
    """Hit the live hosted portal for a slug. Returns (status, hits)."""
    status, body = fetch(f"https://{PORTAL_HOST}/{slug}/login.html", timeout=10)
    low = body.lower()
    return status, [fp for fp in FINGERPRINTS if fp in low]


def detect(url):
    if not url.startswith("http"):
        url = "https://" + url
    base = url.rstrip("/")
    pr = urllib.parse.urlparse(base)
    root = f"{pr.scheme}://{pr.netloc}"
    rdom = reg_domain(pr.netloc)

    result = {
        "url": url,
        "if_app4sales_integration": "no",
        "confidence": "none",
        "platform": "App4Sales / Portal4Sales (Core-portal by Orisha)",
        "slug": None,
        "portal_url": None,
        "tweakwise_detected": False,
        "evidence": [],
        "pages_checked": [],
        "erp_note": (
            "Backend ERP integrations (Exact Online, NetSuite, SAP Business One, "
            "Microsoft Business Central, AFAS, Visma, Fortnox, Rackbeat, etc.) are "
            "server-to-server and are NOT detectable from website HTML."
        ),
        "errors": [],
        "checked_at": datetime.datetime.utcnow().isoformat() + "Z",
    }

    fetched_ok = False
    bare_host_seen = False
    slug = None

    # --- Pass 1: crawl the site (entry page -> ranked B2B links + sitemap) ---
    queue, queued, expanded = [base], {base}, False
    while queue and len(result["pages_checked"]) < MAX_PAGE_FETCHES:
        target = queue.pop(0)
        result["pages_checked"].append(target)
        status, raw = fetch(target, timeout=10)
        if status and status < 500:
            fetched_ok = fetched_ok or bool(raw)
        if not raw:
            if target == base and status == 0:
                result["errors"].append(f"could not fetch {target}")
            continue

        norm = normalize(raw)
        if any(t in norm.lower() for t in TWEAKWISE_TOKENS):
            result["tweakwise_detected"] = True

        s = first_slug(norm)
        if s:
            slug = s
            result["evidence"].append(f"link shop.app4sales.net/{s}/ on {target}")
            break
        if not bare_host_seen and HOST_RE.search(norm):
            bare_host_seen = True

        if not expanded:
            expanded = True
            for u in candidate_links(raw, target):
                if u not in queued:
                    queued.add(u); queue.append(u)
            for u in sitemap_urls(root):
                if u not in queued:
                    queued.add(u); queue.append(u)
            for path in FALLBACK_PATHS:
                u = root + path
                if u not in queued:
                    queued.add(u); queue.append(u)

    # --- Pass 2: slug found -> verify against the live hosted portal --------
    if slug:
        result["slug"] = slug
        result["portal_url"] = f"https://{PORTAL_HOST}/{slug}/login.html"
        status, hits = verify_portal(slug)
        if status == 200 and hits:
            result.update(if_app4sales_integration="yes", confidence="high")
            result["evidence"] += [f"portal HTTP {status}",
                                   "fingerprint: " + ", ".join(hits)]
        elif status == 200:
            result.update(if_app4sales_integration="yes", confidence="medium")
            result["evidence"].append(f"portal HTTP {status} (no fingerprint)")
        else:
            result.update(if_app4sales_integration="yes", confidence="low")
            result["evidence"].append(
                f"portal HTTP {status} — link present, slug did not resolve")
        return result

    # --- Pass 3: no slug link. Check for a custom-domain portal ------------
    # Portal served from the customer's own domain still carries the
    # fingerprint tokens. Probe likely subdomains + the customer's own
    # login/shop pages.
    probes = [f"https://{sub}.{rdom}/login.html" for sub in PORTAL_SUBDOMAINS]
    probes += [f"https://{sub}.{rdom}/" for sub in PORTAL_SUBDOMAINS]
    probes += [root + p for p in ("/login.html", "/shop/login.html",
                                  "/b2b/login.html", "/portal/login.html")]
    for pu in probes[:MAX_PAGE_FETCHES]:
        status, body = fetch(pu, timeout=8)
        if not body:
            continue
        low = normalize(body).lower()
        hits = [fp for fp in FINGERPRINTS if fp in low]
        if len(hits) >= 2:
            result.update(if_app4sales_integration="yes", confidence="high",
                          portal_url=pu)
            result["pages_checked"].append(pu)
            result["evidence"].append(
                "custom-domain portal fingerprint at " + pu +
                " (" + ", ".join(hits) + ")")
            return result

    # --- Pass 4: nothing conclusive ---------------------------------------
    if bare_host_seen:
        result.update(if_app4sales_integration="yes", confidence="low")
        result["evidence"].append(
            "shop.app4sales.net referenced but no resolvable slug found")
        return result

    if not fetched_ok:
        # We never got usable HTML (bot wall / timeout / blocked) — be honest.
        result.update(if_app4sales_integration="unknown", confidence="none")
        result["errors"].append(
            "site returned no usable HTML (bot protection, block, or timeout) "
            "— cannot determine; not a confirmed negative")
        return result

    # Site was readable and no App4Sales footprint anywhere we looked.
    return result


INFO = {
    "name": "App4Sales Integration Detector",
    "version": "2.0.0",
    "what_it_detects": (
        "Whether a website uses the App4Sales / Portal4Sales hosted B2B "
        "ordering portal (incl. custom-domain deployments), the tenant slug, "
        "and Tweakwise usage."
    ),
    "usage": "/api/detect?url=https://a-wholesaler.com",
    "verdicts": {
        "yes": "App4Sales/Portal4Sales confirmed",
        "no": "site was readable and no footprint found anywhere checked",
        "unknown": "site could not be read (bot wall/block/timeout) — NOT a "
                   "confirmed negative",
    },
    "confidence": "high | medium | low | none",
    "limitation": "Backend ERP integrations are server-to-server and cannot be "
                  "detected from website HTML. A company exposing the portal "
                  "only via a private dealer URL has no public signal to find.",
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
                "if_app4sales_integration": "unknown",
                "confidence": "none",
                "errors": [f"{type(e).__name__}: {e}"],
            })

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
