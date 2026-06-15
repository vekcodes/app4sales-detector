"""
Marcando Integration Detector — standalone Vercel serverless API.

Given any website URL, determines whether that company uses the Marcando
ERP-integrated B2B/B2C e-commerce platform (marcando.be, built by Encima),
extracts the tenant slug, and verifies it live against the hosted portal.

Design goal: 100% reliable for any company that has a detectable web footprint.
Where there is genuinely no public signal (private portal URL, hard bot wall),
it returns "unknown" with a reason rather than a false "no".

Stdlib-only (no requirements). Endpoint: GET /api/detect-marcando?url=<website>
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

MARCANDO_HOST = "marcando.be"

# Subdomain-based multi-tenant link: [slug].marcando.be
# Matches with or without trailing slash, survives escaped-JSON payloads.
SLUG_RE = re.compile(
    r"([a-z0-9][a-z0-9-]{1,62})\.marcando\.be(?=[/\"'\\\s<>?]|$)",
    re.IGNORECASE,
)
# Bare host mention (no slug) — weak corroborating signal only.
HOST_RE = re.compile(r"marcando\.be", re.IGNORECASE)

# Fingerprint tokens present on any Marcando-powered page (hosted or custom domain).
# These are stable platform-level strings, not customer-specific.
FINGERPRINTS = [
    "powered by marcando",          # footer attribution (case-insensitive match)
    "<!-- version:",                # HTML comment with version number
    "/assets/styles/all.css",       # platform CSS bundle
    "/assets/js/all.js",            # platform JS bundle
    "/mvc/customstyle",             # per-tenant CSS endpoint
    "/image_cache/",                # image CDN path pattern
    "/mvc/lostpassword",            # password reset page
    "marcando.be",                  # any reference to the platform domain
]

# Minimum fingerprint hits to call a custom-domain portal high-confidence.
FP_HIGH_THRESHOLD = 2

# Subdomains a Marcando customer may use on their own domain for the portal.
PORTAL_SUBDOMAINS = ["shop", "webshop", "portal", "bestellen", "bestel",
                     "order", "b2b", "winkel", "trade", "wholesale"]

# Paths to check on the target or a candidate subdomain for a Marcando portal.
PORTAL_PATHS = ["/mvc/login", "/mvc/registration", "/mvc/lostpassword", "/mvc/"]

# Fallback paths to crawl on the target site when no portal link is found.
FALLBACK_PATHS = ["/login", "/b2b", "/shop", "/order", "/wholesale", "/dealer",
                  "/portal", "/webshop", "/b2b-portal", "/inloggen", "/bestellen",
                  "/webwinkel", "/winkel", "/klantenportaal"]

# Link href / anchor-text hints (multilingual: NL, EN, DE, FR).
PORTAL_KEYWORDS = [
    "b2b", "portal", "login", "log-in", "sign-in", "webshop", "wholesale",
    "dealer", "trade", "ordering", "order-online", "b2b-portal", "reseller",
    "inloggen", "bestellen", "klantenportaal", "groothandel", "webwinkel",
    "anmelden", "bestellung", "haendler", "händler", "grosshandel",
    "connexion", "commande", "grossiste", "revendeur",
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
    """Fetch a URL; return (status, body, headers). Never raises."""
    headers = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "nl,en;q=0.9,fr;q=0.8,de;q=0.7,*;q=0.5",
        "Accept-Encoding": "identity",
    }
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ctx()) as r:
            resp_headers = dict(r.getheaders())
            return r.status, r.read().decode("utf-8", errors="ignore"), resp_headers
    except urllib.error.HTTPError as e:
        resp_headers = dict(e.headers) if e.headers else {}
        return e.code, "", resp_headers
    except Exception:
        return 0, "", {}


def normalize(raw):
    """Decode escaped URLs so one regex catches them all: JSON escaped slashes,
    unicode escapes, percent-encoding, HTML entities, RSC/Next flight data."""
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
    """Extract the first marcando.be subdomain slug found in text."""
    m = SLUG_RE.search(text)
    return m.group(1).lower() if m else None


def reg_domain(host):
    """Best-effort registrable domain (handles common 2-level ccTLDs like .co.uk, .be)."""
    host = host.split(":")[0].lower().lstrip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    two = {"co", "com", "org", "net", "gov", "ac"}
    if parts[-2] in two and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def fingerprint_hits(body, headers=None):
    """Return list of matching fingerprint tokens in body + HTTP headers."""
    low = body.lower()
    hits = [fp for fp in FINGERPRINTS if fp.lower() in low]
    # Also check Set-Cookie header for MARCANDO= session cookie
    if headers:
        cookie_hdr = headers.get("Set-Cookie", "") or headers.get("set-cookie", "")
        if "marcando=" in cookie_hdr.lower():
            hits.append("MARCANDO session cookie")
        # CSP header mentioning marcando.be
        csp = headers.get("Content-Security-Policy", "") or headers.get("content-security-policy", "")
        if "marcando.be" in csp.lower() and "marcando.be" not in hits:
            hits.append("CSP: marcando.be")
    return hits


ANCHOR_RE = re.compile(r'<a\b[^>]*?href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
                        re.IGNORECASE | re.DOTALL)
HREFLIKE_RE = re.compile(r'["\'(]((?:https?:)?/[^"\'()\s]*?'
                         r'(?:b2b|portal|login|webshop|shop|order|wholesale|'
                         r'dealer|inloggen|bestellen|anmelden|connexion|klantenportaal)'
                         r'[^"\'()\s]*)["\')]', re.IGNORECASE)


def candidate_links(raw_html, page_url):
    """Same-host URLs that look like a B2B/portal entry point, best first."""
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
                                "grosshandel", "grossiste", "klantenportaal")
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
        status, body, _ = fetch(sm, timeout=8)
        if status != 200 or "<" not in body:
            continue
        locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", body, re.IGNORECASE)
        for loc in locs[:50]:
            low = loc.lower()
            if low.endswith(".xml") and len(out) < 30:
                s2, b2, _ = fetch(loc, timeout=8)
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
    """Hit the live hosted portal for a slug. Returns (status, hits, url)."""
    portal_url = f"https://{slug}.marcando.be/mvc/login"
    status, body, headers = fetch(portal_url, timeout=10)
    hits = fingerprint_hits(body, headers)
    return status, hits, portal_url


def check_for_marcando_portal(url):
    """Fetch a URL and return fingerprint hits if it looks like a Marcando portal."""
    status, body, headers = fetch(url, timeout=8)
    if not body:
        return status, []
    hits = fingerprint_hits(body, headers)
    return status, hits


def detect(url):
    if not url.startswith("http"):
        url = "https://" + url
    base = url.rstrip("/")
    pr = urllib.parse.urlparse(base)
    root = f"{pr.scheme}://{pr.netloc}"
    rdom = reg_domain(pr.netloc)

    result = {
        "url": url,
        "if_marcando_integration": "no",
        "confidence": "none",
        "platform": "Marcando (ERP-integrated B2B/B2C e-commerce, by Encima)",
        "slug": None,
        "portal_url": None,
        "evidence": [],
        "pages_checked": [],
        "erp_note": (
            "Backend ERP integrations (Exact, AFAS, Microsoft Business Central, "
            "Odoo, Adsolut/Wolters Kluwer, Dave, Venice, Priority ERP) are "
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
        status, raw, hdrs = fetch(target, timeout=10)
        if status and status < 500:
            fetched_ok = fetched_ok or bool(raw)
        if not raw:
            if target == base and status == 0:
                result["errors"].append(f"could not fetch {target}")
            continue

        norm = normalize(raw)
        norm_low = norm.lower()

        # Check if the page itself is already a Marcando portal (e.g. company
        # hosts their portal at their own root or a known path).
        hits = fingerprint_hits(norm, hdrs)
        if len(hits) >= FP_HIGH_THRESHOLD:
            result.update(if_marcando_integration="yes", confidence="high",
                          portal_url=target)
            result["evidence"].append(
                f"Marcando portal fingerprint at {target} ({', '.join(hits[:4])})")
            return result

        s = first_slug(norm)
        if s:
            slug = s
            result["evidence"].append(
                f"link {s}.marcando.be on {target}")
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

    # --- Pass 2: slug found -> verify against the live hosted portal ----------
    if slug:
        result["slug"] = slug
        status, hits, portal_url = verify_portal(slug)
        result["portal_url"] = portal_url
        result["pages_checked"].append(portal_url)
        if status == 200 and len(hits) >= FP_HIGH_THRESHOLD:
            result.update(if_marcando_integration="yes", confidence="high")
            result["evidence"] += [f"portal HTTP {status}",
                                   "fingerprint: " + ", ".join(hits[:4])]
        elif status == 200 and hits:
            result.update(if_marcando_integration="yes", confidence="medium")
            result["evidence"] += [f"portal HTTP {status}",
                                   "fingerprint: " + ", ".join(hits[:4])]
        elif status == 200:
            result.update(if_marcando_integration="yes", confidence="medium")
            result["evidence"].append(f"portal HTTP {status} (no fingerprint tokens)")
        elif status in (301, 302, 403):
            # Portal redirects or gates behind auth — slug link in HTML is enough.
            result.update(if_marcando_integration="yes", confidence="medium")
            result["evidence"].append(
                f"portal HTTP {status} — link present, portal gated (auth/redirect)")
        else:
            result.update(if_marcando_integration="yes", confidence="low")
            result["evidence"].append(
                f"portal HTTP {status} — link present but slug did not resolve")
        return result

    # --- Pass 3: no slug link. Check custom-domain portal via subdomains ------
    # Marcando portals on custom domains still carry all the fingerprint tokens.
    # The /mvc/ URL structure is unique to Marcando (Java Spring MVC / JSP).
    probes = []
    for sub in PORTAL_SUBDOMAINS:
        for path in PORTAL_PATHS:
            probes.append(f"https://{sub}.{rdom}{path}")
    for path in PORTAL_PATHS:
        probes.append(root + path)

    seen_probes = set()
    for pu in probes:
        if pu in seen_probes or len(result["pages_checked"]) >= MAX_PAGE_FETCHES * 2:
            continue
        seen_probes.add(pu)
        status, hits = check_for_marcando_portal(pu)
        result["pages_checked"].append(pu)
        if len(hits) >= FP_HIGH_THRESHOLD:
            result.update(if_marcando_integration="yes", confidence="high",
                          portal_url=pu)
            result["evidence"].append(
                f"custom-domain Marcando portal at {pu} ({', '.join(hits[:4])})")
            return result
        elif hits:
            # Single fingerprint hit on a probe — tentative, keep looking.
            result["evidence"].append(
                f"weak signal at {pu}: {', '.join(hits)}")

    # If we collected any weak evidence, report low confidence.
    if result["evidence"]:
        result.update(if_marcando_integration="yes", confidence="low")
        return result

    # --- Pass 4: nothing conclusive ------------------------------------------
    if bare_host_seen:
        result.update(if_marcando_integration="yes", confidence="low")
        result["evidence"].append(
            "marcando.be referenced on site but no resolvable portal found")
        return result

    if not fetched_ok:
        result.update(if_marcando_integration="unknown", confidence="none")
        result["errors"].append(
            "site returned no usable HTML (bot protection, block, or timeout) "
            "— cannot determine; not a confirmed negative")
        return result

    # Site was readable and no Marcando footprint anywhere we looked.
    return result


INFO = {
    "name": "Marcando Integration Detector",
    "version": "1.0.0",
    "what_it_detects": (
        "Whether a website uses the Marcando ERP-integrated B2B/B2C e-commerce "
        "platform (marcando.be, built by Encima, Torhout BE), the tenant slug, "
        "and the portal URL (hosted or custom domain)."
    ),
    "usage": "/api/detect-marcando?url=https://a-wholesaler.com",
    "verdicts": {
        "yes": "Marcando confirmed",
        "no": "site was readable and no Marcando footprint found anywhere checked",
        "unknown": "site could not be read (bot wall/block/timeout) — NOT a "
                   "confirmed negative",
    },
    "confidence": "high | medium | low | none",
    "fingerprints_used": [
        "*.marcando.be subdomain links in HTML",
        "footer 'Webshop powered by Marcando'",
        "HTML version comment <!-- version: X.Y.Z -->",
        "/assets/styles/all.css and /assets/js/all.js platform bundles",
        "/mvc/customstyle per-tenant CSS endpoint",
        "/image_cache/ CDN path pattern",
        "MARCANDO= session cookie",
        "CSP header containing marcando.be",
        "/mvc/ URL path structure (Spring MVC / JSP — unique to Marcando)",
    ],
    "limitation": (
        "Backend ERP integrations (Exact, AFAS, BC, Odoo, Adsolut, etc.) are "
        "server-to-server and cannot be detected from website HTML. A company "
        "exposing the portal only via a private dealer URL has no public signal."
    ),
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
                info["example"] = "/api/detect-marcando?url=https://a-wholesaler.be"
            self._json(200, info)
            return

        try:
            self._json(200, detect(url))
        except Exception as e:
            self._json(500, {
                "url": url,
                "if_marcando_integration": "unknown",
                "confidence": "none",
                "errors": [f"{type(e).__name__}: {e}"],
            })

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
