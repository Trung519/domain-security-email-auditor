# Domain Security, SSL/TLS, DNS & Email Auth Auditor

Bulk-audit any list of domains or URLs for **cybersecurity posture**, **SSL/TLS certificate health**, **DNS hygiene**, **OWASP HTTP security headers**, and **Email Authentication (SPF, DMARC, DKIM, MTA-STS, TLS-RPT, BIMI)**—with a **0–100 Security Score**, **`A+` to `F` grade**, and **severity-ranked remediation steps** in one normalized dataset row per domain.

Pure public DNS, TLS socket, RDAP, and HTTPS probes—**no headless browser startup overhead, no proxies, no logins, no API keys required**.

---

## Why Use This Actor?

Most Apify domain tools check only basic WHOIS or raw DNS records. This Actor evaluates **all 5 security & deliverability pillars** in one structured output:

1. **Email Authentication & Deliverability (`30 pts`)**
   - **MX & Provider Detection:** Automatically fingerprints Google Workspace, Microsoft 365, Cloudflare Email Security, Proofpoint, Mimecast, Proton Mail, Zoho, Amazon SES, Fastmail, and more.
   - **Recursive SPF 10-Lookup Audit (RFC 7208):** Recursively expands `include:` and `redirect=` chains (with loop protection) to catch **>10 DNS lookup PermErrors**, multiple-SPF record errors, deprecated `ptr` usage, and weak qualifiers (`+all`, `?all`, `~all` vs `-all`).
   - **DMARC Enforcement (RFC 7489):** Parses `p=`, `sp=`, `pct=`, `adkim=`, `aspf=`, `rua=`, and `ruf=` on `_dmarc.<apex>`.
   - **DKIM Selector Discovery (RFC 6376):** Probes 16 common provider selectors (`google`, `selector1`, `selector2`, `default`, `dkim`, `k1`, `k2`, `s1`, `s2`, `mail`, `mandrill`, `pm`, `protonmail`, `zendesk1`, `hs1`, `hs2`) plus custom selectors across both TXT and CNAME records.
   - **MTA-STS, TLS-RPT & BIMI:** Checks `_mta-sts` DNS + `/.well-known/mta-sts.txt` (`mode: enforce|testing`), `_smtp._tls`, and `default._bimi`.

2. **SSL/TLS Certificate & Transport Security (`25 pts`)**
   - Direct TLS socket handshake on port 443 reporting protocol (`TLSv1.3` / `TLSv1.2`), cipher suite, ALPN (`h2`), CA chain trust, SAN count, hostname match, certificate issuer, and **days until expiry**.
   - Verifies plain `http://` automatically upgrades to `https://`.

3. **OWASP HTTP Security Headers & Cookie Hardening (`25 pts`)**
   - Evaluates `Strict-Transport-Security` (HSTS `max-age`, `includeSubDomains`, `preload`), `Content-Security-Policy` (flags `unsafe-inline`, `unsafe-eval`, wildcards `*`), `X-Frame-Options` / CSP `frame-ancestors`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, and `COOP`/`CORP`.
   - Audits every `Set-Cookie` header for missing `Secure`, `HttpOnly`, and `SameSite` flags, plus dangerous `CORS` (`*` + `Allow-Credentials: true`).

4. **DNS Infrastructure, CAA, DNSSEC & Authoritative RDAP (`10 pts`)**
   - Resolves `A`, `AAAA` (IPv6), `NS` (with DNS provider detection), `SOA`, and `CAA` (Certificate Authority Authorization).
   - Verifies **DNSSEC** validation (`AD` bit via DNS-over-HTTPS).
   - Queries the official **IANA RDAP bootstrap** for registrar name, registration age, **domain expiration countdown**, and EPP transfer lock (`clientTransferProhibited`).

5. **Disclosure & Attack-Surface Hygiene (`10 pts`)**
   - Validates RFC 9116 `/.well-known/security.txt` (rejecting HTML soft-404s and flagging expired `Expires:` dates).
   - Checks for mixed-content `http://` scripts/forms on HTTPS pages and `Server`/`X-Powered-By` version leaks.

---

## Transparent Pay-Per-Event Pricing

- **$0.00 Actor start fee**
- **$0.003 per successfully audited domain** (`$3.00 / 1,000 domains`) via the `domain-audited` event
- **Unreachable / DNS-failed domains and duplicate inputs are free** (never charged)
- Full native support for Apify `maxTotalChargeUsd` spending limits

---

## Input Parameters

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `targets` | `string[]` | `["apify.com", "stripe.com", "cloudflare.com"]` | Domains (`stripe.com`), URLs (`https://apify.com`), or email domains (`ops@acme.com`). Normalized & deduplicated. |
| `startUrls` | `object[]` | `[]` | Optional Apify `requestListSources` array merged with `targets`. |
| `maxDomains` | `integer` | `100` | Maximum unique targets audited per run (`1–10000`). |
| `concurrency` | `integer` | `5` | Parallel domains audited concurrently (`1–20`). |
| `timeoutMs` | `integer` | `10000` | Network timeout per probe in milliseconds (`2000–30000`). |
| `maxRetries` | `integer` | `2` | Retries with backoff for HTTP 429 / 5xx / transient errors (`0–5`). |
| `checkEmailAuth` | `boolean` | `true` | Audit MX, recursive SPF, DMARC, DKIM, MTA-STS, TLS-RPT, and BIMI. |
| `checkTls` | `boolean` | `true` | Inspect live TLS socket certificate & HTTP-to-HTTPS redirect. |
| `checkHttpHeaders` | `boolean` | `true` | Audit HSTS, CSP, cookies, CORS, mixed content, and `security.txt`. |
| `checkDnssec` | `boolean` | `true` | Verify DNSSEC validation via Cloudflare DoH. |
| `checkRdap` | `boolean` | `true` | Query authoritative IANA RDAP for registrar, expiry & transfer lock. |
| `customDkimSelectors` | `string[]` | `[]` | Extra DKIM selector names to probe alongside the 16 built-in selectors. |
| `userAgent` | `string` | `DomainSecurityAuditor/1.0` | HTTP `User-Agent` header for HTTP/RDAP probes. |

---

## Use Cases

- **Cybersecurity & MSP Prospecting:** Batch-audit 1,000+ prospect domains for missing DMARC (`p=none`), broken >10-lookup SPF, missing HSTS/CSP, or expiring TLS certs—then pitch exact remediation.
- **B2B Cold Email & Deliverability Ops:** Verify SPF recursion limits, DMARC enforcement, DKIM selectors, and Google/M365 mail routing before launching outbound campaigns.
- **Vendor Risk & M&A Technical Due Diligence:** Generate normalized security posture scorecards (`A+` to `F`) across third-party SaaS vendors in seconds.
- **Automated Monitoring & AI Agents:** Schedule recurring Apify runs or call via MCP/API to detect expiring SSL certificates, domain expirations, or security header regressions.

---

## Sample Input

```json
{
  "targets": [
    "apify.com",
    "stripe.com",
    "cloudflare.com",
    "github.com"
  ],
  "maxDomains": 100,
  "concurrency": 5,
  "checkEmailAuth": true,
  "checkTls": true,
  "checkHttpHeaders": true,
  "checkDnssec": true,
  "checkRdap": true
}
```

---

## Sample Output (Observed Live Audit Excerpt)

Each audited domain writes one clean record to the default dataset (plus an aggregate `AUDIT_SUMMARY` JSON in the default Key-Value Store):

```json
{
  "domain": "apify.com",
  "apexDomain": "apify.com",
  "status": "ok",
  "overallScore": 92,
  "grade": "A",
  "riskLevel": "Low",
  "emailAuthScore": 30,
  "tlsScore": 25,
  "headersScore": 19,
  "dnsScore": 10,
  "hygieneScore": 8,
  "emailProvider": "Google Workspace",
  "dnsProvider": "AWS Route 53",
  "spfValid": true,
  "spfPolicy": "hardfail",
  "spfLookupCount": 10,
  "spfExceedsLimit": false,
  "dmarcFound": true,
  "dmarcPolicy": "reject",
  "dkimFound": true,
  "dkimSelectorsFound": ["google"],
  "mtaStsFound": true,
  "tlsValid": true,
  "tlsProtocol": "TLSv1.3",
  "tlsDaysRemaining": 189,
  "redirectsToHttps": true,
  "hstsEnabled": true,
  "cspEnabled": true,
  "securityHeadersCount": 5,
  "insecureCookiesCount": 0,
  "caaConfigured": true,
  "dnssecEnabled": true,
  "securityTxtFound": true,
  "domainExpiryDate": "2035-06-02",
  "domainDaysRemaining": 3094,
  "durationMs": 1459
}
```
