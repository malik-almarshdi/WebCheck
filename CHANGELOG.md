# Changelog

## 1.0.0 – 2026-12-07

First complete release.

### Final review changes (hosting compatibility, issue locations)
- **Fixed: a Render free-tier site was reported as "HTTP 503, 0 pages".** The root cause was a hosting cold start: Render immediately answers 503 with `x-render-routing: hibernate-pending-wake` while a sleeping free service starts. WebCheck now recognises this and waits for up to 90 s, showing the wait in the progress panel, then continues the scan. See README section 4.
- **Bounded retries.** Transient 502/503/504 and dropped connections are retried with short backoff and strict caps, and `Retry-After` is honoured. Persistent conditions are never retried.
- **Precise availability states.** These replace a bare status code: available, waking up, temporary server error, persistent server error, suspended or not deployed, DNS failure, connection failure, timeout, TLS error, access restricted, bot protection, rate limited and not found. Each comes with an explanation and a request timeline.
- **Bot protection is recognised and reported, never bypassed.** This covers Cloudflare challenges plus Sucuri, Imperva, DataDome, DDoS-Guard and Akamai blocks.
- **Honest request headers.** The User-Agent uses the standard `Mozilla/5.0 (compatible; WebCheck/…)` format with normal Accept and Language headers, and there is no browser imitation.
- **TLS certificates are verified with the operating system's certificate store** (through `truststore`), the same one Chrome and `curl.exe` use.
- **Exact locations.** Every finding now lists where it occurs: the page, the line number in the HTML source, and the HTML snippet.
- **"Why it matters".** Every finding explains its impact, in the interface and in the PDF.
- **JavaScript-rendered pages** (single-page app shells) are detected and explained.
- Security headers are no longer judged on hosting error or loading pages.
- New setting: `WEBCHECK_WAKE_WAIT_SECONDS`.
- README: a live demo checklist was added.

### Changed after the first 1.0.0 package
- **Removed the mandatory ownership/consent checkbox.** A scan now starts straight away from just a URL. The API no longer needs a `consent` field, and ignores one if it is sent. A small notice asking users to use the tool responsibly, which blocks nothing, replaces it. Every security protection is unchanged: SSRF checks, public-IP validation, NAT64 handling, DNS pinning, redirect checks and rate limits.

### Features
- A dashboard with a URL input and scan options, live scan progress with cancel, a list of recent scans for the session, and empty, loading and error states.
- The scanning engine checks:
  - availability, response time and HTTPS
  - broken internal links
  - broken images, with optional checking of CDN images
  - page titles and meta descriptions
  - image alt text
  - security headers
- Results show summary cards, three charts, an overview of the checks, findings you can search and filter with expandable detail, and a table of the pages scanned.
- PDF report built with ReportLab: summary, statistics, severity breakdown, every issue with its fix, and recommendations. Unicode font and Arabic shaping are supported.
- A JSON API and a `/healthz` endpoint.

### Security
- SSRF protection on every request and every redirect hop. Private, loopback, link-local, metadata, CGNAT, reserved and multicast addresses are blocked.
- NAT64 support. Addresses in `64:ff9b::/96` are judged by the IPv4 address inside them, so networks with DNS64 can scan public sites while NAT64-wrapped private addresses stay blocked.
- DNS pinning. Connections go only to the validated IP, and the peer address is checked again after connecting. This stops DNS rebinding.
- Rate limiting with automatic slow-down when a site answers HTTP 429, per-request and per-scan time limits, and session isolation.
- Defences for the app itself: a CSRF Origin check, a strict CSP for WebCheck's own pages, and escaping of all scanned content.

### Fixes from the final review
- Input with `://` inside a query string (for example `example.com/?next=http://x`) was wrongly rejected.
- `:0` was accepted and silently changed to port 80.
- IPv6 literal URLs lost their brackets in the crawler.
- A `<title>` inside an inline SVG icon hid a missing page title.
- HTTP 429 was reported as a broken link.
- Cancelling a scan didn't stop link and image checks that were already queued.
- A start URL that isn't HTML gave empty results with no explanation.
- Concurrent PDF downloads could write the same file at the same time. Saved reports now expire after 24 hours, and tests no longer write into `reports/`.
- Client IPs could be spoofed through `X-Forwarded-For`. `ProxyFix` is now used.
- API errors (405) are now returned as JSON.
- Frontend:
  - the poll error counter now resets after a successful poll
  - a scan cancelled before it started now shows a message
  - the Results link now works before the first scan
  - right-to-left page titles now display correctly
  - stat-card labels no longer wrap unevenly
- PDF table columns no longer split words with the wider Unicode font.
