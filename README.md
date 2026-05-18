# App4Sales Integration Detector

A standalone, zero-dependency API that answers one question for any website:

> **Does this company use the App4Sales / Portal4Sales B2B ordering portal?**

It returns `if_app4sales_integration: yes | no` plus the tenant slug, the
verified portal URL, confidence, and supporting evidence.

This is a **separate project** — it does not modify or depend on any other repo.

## How it works

App4Sales (product *Core-portal* by Orisha, formerly *Portal4Sales*) hosts the
B2B webshop at `shop.app4sales.net/<slug>/`. A customer's normal website just
has a "Login / Order" button linking to it. The detector:

1. Fetches the customer site (homepage + common entry paths `/login`, `/b2b`,
   `/shop`, `/order`, `/wholesale`, `/dealer`, `/portal`) and looks for a
   `shop.app4sales.net/<slug>/` link.
2. Extracts the **tenant slug** (a per-company id — *not* derivable from the
   company name, so it is always read from the live link).
3. Verifies the slug live against `https://shop.app4sales.net/<slug>/login.html`
   (HTTP 200 + portal fingerprint: `p4sbase`, `lang="xyz"`, `mainviewmodel`,
   `registrationpanel`).

## API

### Detect
```
GET /api/detect?url=https://a-wholesaler.com
```

Example response:
```json
{
  "url": "https://a-wholesaler.com",
  "if_app4sales_integration": "yes",
  "confidence": "high",
  "platform": "App4Sales / Portal4Sales (Core-portal by Orisha)",
  "slug": "fyrongroup",
  "portal_url": "https://shop.app4sales.net/fyrongroup/login.html",
  "tweakwise_detected": false,
  "evidence": [
    "link:shop.app4sales.net/fyrongroup/ found on /",
    "portal HTTP 200",
    "fingerprint: p4sbase, lang=\"xyz\", mainviewmodel, registrationpanel"
  ],
  "checked_paths": ["/"],
  "erp_note": "Backend ERP integrations ... are NOT detectable from website HTML.",
  "checked_at": "2026-05-18T10:30:00Z"
}
```

### Info
```
GET /api/info        (or /)
```

## Confidence levels

| Value    | Meaning |
|----------|---------|
| `high`   | Portal link found **and** live portal returns 200 with fingerprint |
| `medium` | Portal link found, portal returns 200, but no fingerprint match |
| `low`    | Portal link found, but slug did not resolve (renamed/dead tenant) |
| `none`   | No App4Sales portal link found anywhere checked |

## Important limitation

Backend **ERP integrations** (Exact Online, NetSuite, SAP Business One,
Microsoft Business Central, AFAS, Visma, Fortnox, Rackbeat…) are
server-to-server connections and are **not present in website HTML**. No
scraper can detect them; this tool intentionally does not claim to.

## Deploy to Vercel

```
vercel        # preview
vercel --prod # production
```
No dependencies to install — `requirements.txt` is intentionally empty.
