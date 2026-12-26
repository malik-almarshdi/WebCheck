<p align="center">
  <img src="static/images/logo.svg" alt="WebCheck logo" width="84" height="84">
</p>

<h1 align="center">WebCheck</h1>
<p align="center"><b>Automated Website Quality Scanner</b> – find broken links, broken images, missing metadata, weak security headers and availability problems on any public website, with the exact location of every issue, why it matters and how to fix it.</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%20–%203.14-3776AB?logo=python&logoColor=white">
  <img alt="Flask" src="https://img.shields.io/badge/Flask-3.x-000000?logo=flask&logoColor=white">
  <img alt="Tests" src="https://img.shields.io/badge/tests-348%20passing-2ea44f">
  <img alt="Browser tests" src="https://img.shields.io/badge/browser%20tests-7%2F7-2ea44f">
  <img alt="Version" src="https://img.shields.io/badge/version-1.1.0-3b82f6">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue">
</p>

---

## Overview

WebCheck is a web application built with Python and Flask. Enter the URL of any publicly accessible website, click **Start Scan**, and WebCheck crawls the site's public pages. There's no registration, no login and no API key. Every result comes from real HTTP requests and real HTML analysis; there is no mock data.

For every issue it finds, WebCheck shows:

- **where it is:** the page, the **line number in the page source** and the HTML snippet involved
- **why it matters** for visitors, accessibility or search engines
- **how to fix it**

When a site can't be scanned, WebCheck explains exactly why: for example a hosting cold start, a DNS failure, a temporary or persistent server error, restricted access, or bot protection. Results can be exported as a PDF report.

> **WebCheck performs basic, non-intrusive quality checks. It is not a complete security audit.**
> It only reads publicly accessible pages with rate-limited `GET`/`HEAD` requests. It never logs in, submits forms, or bypasses authentication, CAPTCHAs or anti-bot protection. Please use it responsibly.

## Screenshots

| Dashboard | Scan results |
|---|---|
| ![WebCheck dashboard](docs/screenshots/dashboard.png) | ![Scan results with charts](docs/screenshots/results.png) |

**Issue details: what was found, why it matters, how to fix it, and the exact location (page, line number, HTML snippet)**

![Finding detail with exact location](docs/screenshots/finding-detail.png)

**Availability diagnosis: a sleeping free-tier site is waited out instead of being reported as down**

![Cold-start progress](docs/screenshots/cold-start-progress.png)
![Cold-start diagnosis with request timeline](docs/screenshots/cold-start-diagnosis.png)

| PDF report: summary | PDF report: issues with locations | Mobile layout |
|---|---|---|
| ![PDF report summary page](docs/screenshots/pdf-report-summary.png) | ![PDF report issues page](docs/screenshots/pdf-report-issues.png) | ![Mobile layout](docs/screenshots/mobile.png) |

<sub>The screenshots show a scan of the bundled demo website (`tests/fixture_site.py`), which has deliberate problems.</sub>

## Main features

- **One-click scanning:** enter a URL and scanning starts immediately, with live progress (Availability → Crawling → Links → Images → Analysis) and a Cancel button.
- **Quality checks:**
  - availability and response time
  - HTTPS
  - broken internal links
  - broken images, including "soft 404s" and, optionally, images hosted on CDNs
  - missing, empty, duplicate or overly long page titles
  - meta descriptions
  - images missing alt text
  - the security headers CSP, HSTS, X-Content-Type-Options and X-Frame-Options
  - pages that are rendered entirely by JavaScript
- **Exact locations:** the page, the line number in the HTML source, and the HTML snippet for every link, image, title and meta problem.
- **"Why it matters" and "How to fix it"** for every finding, plus five severity levels (Critical, High, Medium, Low, Informational).
- **Precise availability states:**
  - available
  - waking up (hosting cold start)
  - temporary server error
  - persistent server error
  - suspended or not deployed
  - DNS failure
  - connection failure
  - timeout
  - TLS error
  - access restricted
  - bot protection
  - rate limited
  - not found

  Each comes with a request timeline.
- **Real-world hosting compatibility:**
  - Render free-tier cold starts are recognised and waited out.
  - Temporary 502/503/504 errors get a limited number of retries with short backoff, and `Retry-After` is honoured.
  - Cloudflare and other bot-protection challenges are recognised and reported, **never bypassed**.
- **Results dashboard:**
  - seven summary cards
  - three charts (Chart.js)
  - an overview of the checks
  - findings you can search and filter by severity and category
  - a table of the pages scanned
  - a list of recent scans for the session
- **PDF report** (ReportLab) with a summary, statistics, an availability diagnosis, every issue with its location, impact and fix, and recommendations. Arabic and other non-Latin text displays correctly.
- **Security by design:**
  - SSRF protection on every request and every redirect.
  - Private, internal and cloud-metadata addresses are blocked, including NAT64 forms of them.
  - DNS pinning prevents DNS rebinding.
  - Strict time, page, depth and rate limits.
  - TLS certificates are verified with the operating system's certificate store.
  - A strict Content-Security-Policy and a CSRF check protect the app itself.
- **Works offline:** all front-end libraries and fonts are bundled, so the app makes no CDN calls.

## Technologies used

| Layer | Technologies |
|---|---|
| Backend | Python 3.10+, Flask 3, Requests, urllib3 (custom DNS-pinned connections), BeautifulSoup 4 |
| Frontend | HTML5, CSS3, vanilla JavaScript, Bootstrap 5.3, Bootstrap Icons, Chart.js 4 (all bundled locally) |
| PDF reports | ReportLab, DejaVu Sans font, arabic-reshaper and python-bidi (Arabic shaping and right-to-left text) |
| TLS | truststore (verification with the operating system's certificate store) |
| Testing | pytest, pypdf (checks PDF content), cryptography (local HTTPS test server), Playwright with Chromium (browser checks during development) |

## Installation and setup

Requires **Python 3.10 or newer**. See [Testing and verification](#testing-and-verification) for the versions tested.

**Windows (PowerShell)**

```powershell
cd WebCheck
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

If PowerShell refuses to run the activation script, run this once: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`. Or use `cmd` with `.venv\Scripts\activate.bat`.

**macOS / Linux**

```bash
cd WebCheck
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5000** in your browser (see also [Running the application](#running-the-application)).

All front-end assets are included in the project: Bootstrap 5.3, Bootstrap Icons, Chart.js 4, and the Inter and JetBrains Mono fonts. The PDF font, DejaVu Sans, is included too. The app needs no CDN and no internet access except to reach the sites you scan.

### Running the tests

```bash
python -m pytest -q
```

The suite has 348 tests, plus 7 browser tests that run when Playwright is installed. It starts its own local test website with deliberate problems, so it needs no internet access.

For development, install the extra tools and run the same checks as CI:

```bash
pip install -r requirements-dev.txt
python -m playwright install chromium      # once, for the browser tests
ruff check .                               # lint
python -m pytest -q                        # all tests, including tests/e2e
pip-audit -r requirements.txt --ignore-vuln GHSA-rr9w-vmjp-9cg9   # see the comment in .github/workflows/ci.yml
```

---

## Running the application

Start the server with `python app.py` and open http://127.0.0.1:5000. Then:

1. Enter a URL such as `example.com` or `https://www.example.com/blog`. If you leave out the scheme, `https://` is added.
2. Optionally, open **Scan options**:
   - **Max pages**: 5–50 (default 20).
   - **Crawl depth**: 0–5 (default 3).
   - **Also check images hosted on other domains (CDNs)**: off by default.
3. Click **Start Scan**. The scan begins immediately, and a progress panel shows the current stage (Availability → Crawling → Links → Images → Analysis), live counters and a **Cancel** button. If the site is asleep (a hosting cold start), the progress message says so and shows how long WebCheck is waiting.
4. The results appear:
   - **Summary cards**: pages scanned, links checked, images checked, issues found, passed checks, failed checks and warnings.
   - **Availability diagnosis**, shown whenever the site wasn't simply up: the state (for example "Temporarily unavailable – still waking up"), what happened, why it matters, what to do, and a **request timeline** of every attempt.
   - **Availability strip**: HTTP status, response time, protocol and server.
   - **Three charts**: findings by severity, check outcomes, and issues by category.
   - **Checks overview**.
   - **Detailed results**: search, filter by severity and category, and click a row to see **What was found**, **Why it matters**, **How to fix it**, the evidence, and the **Exact location**. The location gives the page, `line N` of its HTML source (open it with Ctrl+U in the browser) and the HTML snippet, such as `<a href="/old-page">Old page</a>`.
   - **Pages scanned** table.
5. **Export PDF** downloads the report. A copy is also saved in `reports/`.
6. **Recent scans** in the sidebar lists the scans from your current browser session. Click one to reopen it. **Re-scan** repeats a scan.

---

## Testing and verification

### Automated tests: 348 tests, all passing

```bash
python -m pytest -q
```

The suite starts its own local test website with deliberate problems, so it needs **no internet access**. Version 1.1.0 was installed from a clean copy (new virtual environment and `pip install -r requirements.txt`) and tested on each Python version:

| Python | Result |
|---|---|
| 3.10 | 348 passed, 1 skipped |
| 3.11 | 348 passed, 1 skipped |
| 3.12 | 348 passed, 1 skipped |
| 3.13 | 348 passed, 1 skipped |
| 3.14 | 348 passed, 1 skipped |

The 1 skip is the browser test module, which skips itself as a unit when Playwright isn't installed.

### Browser tests: 7/7 passed

`tests/e2e/test_ui_smoke.py` drives the real dashboard in headless Chromium. It checks:
- the page loads with no JavaScript errors
- input validation, and server-side blocking of a private address
- a full scan of the demo site, the exact location of a broken link, the PDF download and the recent-scans list
- stat-card labels aren't cut off at 1440, 1680 and 1920 px (a regression test)
- the mobile layout (390 px) has no horizontal overflow

They run in CI on every push. To run them locally, install `requirements-dev.txt` and Chromium. (The v1.0 release was also checked with a longer 40-step browser script during development; that script isn't in the repository.)

### Continuous integration

GitHub Actions (`.github/workflows/ci.yml`) runs four jobs on every push and pull request:
- **lint:** ruff
- **test:** the full suite on Python 3.10 to 3.14
- **e2e:** the browser tests in Chromium; a missing browser fails the job
- **audit:** `pip-audit` for known vulnerabilities in the dependencies

### Not verified

- **Windows.** All testing ran on Linux. The code is cross-platform Python and all dependencies publish Windows wheels, but it hasn't been run on Windows.
- **Real Cloudflare and real Render.** Their behaviour is reproduced with local emulations based on documentation and public reports. It wasn't tested against the real services.
- **Real internet sites.** The development environment had no direct internet access. All scanning was tested against the bundled local demo website.

## What is checked

| Check | Details | Severity when it fails |
|---|---|---|
| Website availability | Reachability, HTTP status, redirect chain, hosting and bot-protection signals; see [Availability states](#availability-states) | Depends on the state (see [Availability states](#availability-states)) |
| Response time | Measured for the start page | Low if over 3 s; Medium if over 8 s |
| HTTPS | Whether the final URL is served over HTTPS | Medium |
| Broken internal links | Every same-site link found on crawled pages. Pages already crawled reuse their result; other links get `HEAD`, and any error is confirmed with `GET` to avoid false positives. | High for 5xx; Medium for 404 and other 4xx, timeouts and unreachable links; Low for 401/403 and redirects to blocked destinations |
| Broken images | Same-site images by default; CDN images too if the option is on. An image fails if it returns 4xx/5xx, can't be loaded, or returns HTML instead of an image (a "soft 404"). | Medium; Low for an empty `src` |
| Page titles | `<title>` missing or empty. A `<title>` inside an inline `<svg>` doesn't count. Duplicate titles are Low; titles over 60 characters are Info. | Medium |
| Meta descriptions | `<meta name="description">` missing or empty. Over 160 characters is Info. | Low |
| Image alt text | `<img>` tags with no `alt` attribute. `alt=""` is accepted, because it is correct for decorative images. | Low |
| Security headers | Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options. CSP `frame-ancestors` counts as covering X-Frame-Options; HSTS is "not applicable" over plain HTTP. | Low (a hardening recommendation) |

| Server-rendered content | Detects pages whose HTML is an empty shell filled in by JavaScript (single-page apps) | Info |

**Severity scale:** Critical, High, Medium, Low, Informational. Missing metadata and missing security headers are never rated Critical or High.

**Check outcome:**
- **Failed:** the check has at least one Critical, High or Medium finding.
- **Warning:** its findings are Low only.
- **Passed:** anything else.
- **Skipped:** the check couldn't run because the site was down.

**Issues found** counts every finding except Informational ones.

**Informational notes** cover things like:
- redirects
- page, link, image and time limits being reached
- external links and images that weren't checked
- a start URL that isn't an HTML page
- links or images the server refused with HTTP 429 (rate limited). These aren't counted as broken, and WebCheck slows down automatically.

### Availability states

The start page puts the site into exactly one state:

| State | When | Severity | Retries |
|---|---|---|---|
| **Website available** | The page loaded, possibly after retries or a cold start | – (Low note "Slow cold start" if it had to wake up; Info note if a temporary error recovered) | – |
| **Temporarily unavailable – still waking up** | A hosting cold start was still in progress after the wait (Render `x-render-routing: hibernate…`) | High (temporary, not an outage) | Polls for up to 90 s |
| **Temporary server error** | 502/503/504 that didn't recover within the retries | High | 3 attempts, 1.5 s and 3 s apart (honours `Retry-After` up to 5 s) |
| **Persistent server error** | 500 or another non-gateway 5xx, or the platform reports the app failed to start (`hibernate-wake-error`) | Critical | none |
| **Service suspended / not deployed** | Render `suspend*` / `no-deploy` | Critical | none |
| **DNS resolution failure** | The domain name doesn't resolve | Critical | none |
| **Connection failure** | Connection refused, network unreachable, or connection dropped | Critical | 1 retry after 2 s |
| **No response (timeout)** | No answer within the timeouts | Critical | 1 retry after 2 s |
| **TLS/SSL error** | Certificate not trusted, expired, or for another name | High | none |
| **Access restricted** | 401/403; WebCheck doesn't log in | Medium | none |
| **Blocked by bot protection** | Cloudflare challenge (`cf-mitigated: challenge` or a challenge page), Sucuri, Imperva, DataDome, DDoS-Guard or Akamai blocks | Low; reported, **never bypassed** | none |
| **Rate limited** | 429 | Low | none |
| **Start page not found / client error** | 404, 410 or another 4xx | High | none |
| **Blocked destination / redirect loop** | Redirect to a private address, or more than 5 redirects | High | none |

When the site isn't available, the content checks and the security-header check are marked **Skipped**. The response came from a hosting platform or a protection layer, not from the website, so judging its headers would be misleading.

Inner pages get up to 2 retries for 502/503/504 (1 s, then 2 s). Link and image checks get 1 retry. Every wait stops immediately if the scan is cancelled or reaches its time limit.

### Request headers

WebCheck identifies itself honestly in the standard format used by well-behaved crawlers: `User-Agent: Mozilla/5.0 (compatible; WebCheck/<version>; website quality scanner)`. It also sends normal `Accept`, `Accept-Language` (`en-US, en, ar`) and `Accept-Encoding` headers. It does **not** imitate a browser: there are no fake browser version strings and no `Sec-CH-UA` or `Sec-Fetch-*` headers. It never solves CAPTCHAs or challenges, and never logs in.

---

## Case study: HTTP 503 from a Render-hosted site

**The report:** for `https://emergency-crisis-management-platform.onrender.com/`, Chrome showed the full Arabic home page and `curl.exe` got HTTP 200 in 0.42 s. WebCheck v1.0 reported HTTP 503, scanned 0 pages and stopped.

**What was ruled out:**
- **DNS, NAT64 and DNS pinning:** a 503 is an HTTP response, so DNS resolution, the connection to the pinned IP and the TLS handshake had all succeeded. A DNS or pinning problem would have produced a connection or TLS error instead.
- **TLS (SNI and certificate checks):** these are tested with a local HTTPS server and work through the pinned connections.
- **Redirects, connection reuse and response parsing:** a 503 with no redirect happens before any of those come into play.

**Root cause:** Render's free tier puts a web service to sleep after 15 minutes without traffic, and waking it takes about a minute. Render documents that it "displays a loading page to connecting browsers while a service is spinning up". Developers who have inspected that page report that it is served immediately with **HTTP 503** and the header **`x-render-routing: hibernate-pending-wake`**. Chrome shows the site because that loading page refreshes itself until the app is up. Once the app is awake, every client gets 200; that is what `curl` saw, since its 0.42 s response time shows the service was already running. WebCheck v1.0 treated the platform's temporary 503 as a fatal start-page error after a single request. It also sent `Accept: text/html`, so Render treated it like a browser and served it the loading page.

**The fix in this version:**
1. Render's `x-render-routing` values are recognised:
   - `hibernate*`: the service is waking up, which is temporary.
   - `hibernate-wake-error`: the app failed to start.
   - `suspend*` and `no-deploy`: persistent; the service is suspended or has nothing deployed.
2. While a site is waking up, WebCheck waits and polls for up to 90 s, with pauses of 3, 5, 8 and then 10 s. The progress panel shows the wait. Each poll sends `Accept: */*` with a 45 s read timeout, so the platform can hold the request until the app answers rather than serve the loading page. When the site wakes up, the scan continues normally, and the report adds a Low note, "Slow cold start", with the measured wake-up time.
3. Other 502/503/504 errors are retried a limited number of times, with short backoff and strict caps.
4. A precise state is reported instead of "HTTP 503" (see [Availability states](#availability-states)).
5. Certificates are verified against the operating system's certificate store, the same one Chrome and `curl.exe` on Windows use, through the `truststore` package. Before, Python used its own bundled list. If the OS store isn't available, the bundled list is still used.

**What remains unverified:** the development environment couldn't reach `onrender.com`. The fix is built on Render's documentation and on behaviour reported by other developers, and it is tested against a local emulation (`tests/fixture_site.py`, routes `/host/*`), not against the real site. If Render ever stops starting a service for non-browser requests, WebCheck reports "Temporarily unavailable – still waking up" with the instruction to open the site once in a browser and scan again.

---

## Scanning rules and safety

### SSRF protection (`scanner/url_safety.py`)

- Only `http` and `https` URLs are accepted, without embedded credentials and only on ports 80, 443, 8080 or 8443. Port 0 and invalid ports are rejected.
- Internal host names are rejected: `localhost`, `*.local`, `*.internal`, `*.lan`, `*.corp`, `metadata.google.internal` and similar.
- **Every** IP address a host resolves to must be public. If one address is private, the whole host is blocked. The blocked ranges are:
  - loopback
  - RFC 1918 private ranges
  - link-local, including the cloud metadata address `169.254.169.254`
  - CGNAT (`100.64/10`)
  - multicast, reserved, documentation and unspecified addresses
  - IPv6 unique-local and site-local addresses

  Decimal and hex IP notation, such as `http://2130706433/`, resolves to these ranges and is blocked as well.
- **IPv6 addresses that carry an IPv4 address are judged by that IPv4 address:**
  - **NAT64** `64:ff9b::/96` (RFC 6052). Networks with DNS64 return these addresses for ordinary public sites. For example, `64:ff9b::d818:3912` contains 216.24.57.18, so it is allowed. `64:ff9b::7f00:1` (127.0.0.1) and `64:ff9b::a9fe:a9fe` (169.254.169.254) are blocked.
  - IPv4-mapped addresses (`::ffff:a.b.c.d`).
  - 6to4 addresses (`2002::/16`).

  The local-use NAT64 prefix `64:ff9b:1::/48` (RFC 8215) and Teredo addresses are always blocked.

### DNS pinning against rebinding (`scanner/pinned_connection.py`)

For every new connection, WebCheck:
1. resolves the host name **once**,
2. validates **every** address returned,
3. connects **only to one of those validated IPs**, and
4. checks the socket's actual peer address again before sending anything.

TLS keeps the real host name for SNI and certificate verification. Certificates are verified against the **operating system's certificate store** (through `truststore`). Proxy settings in the environment (`HTTP(S)_PROXY`, `.netrc`) are **ignored** for scan traffic, because a proxy would do its own DNS lookups. As a consequence, **WebCheck must be able to reach the target sites directly**.

### Redirects

Redirects are followed by hand. The URL of every hop is checked, and its connection goes through the same validated, pinned resolution. The maximum is 5 hops, so redirect loops stop.

### Limits

| Limit | Value |
|---|---|
| Timeouts | 5 s to connect, 12 s per read, 30 s total for one request (45 s read while waiting for a cold start) |
| Retries | Start page: see [Availability states](#availability-states). Inner pages: 2. Links and images: 1. Only for 502/503/504 or dropped connections. |
| Cold-start wait | Up to 90 s (`WEBCHECK_WAKE_WAIT_SECONDS`, 0–240) |
| HTML body size | 3 MB |
| Pages | Default 20, maximum 50 |
| Crawl depth | Default 3, maximum 5 |
| Links and images | Up to 300 each |
| Whole scan | Stops after **5 minutes**, with partial results labelled as such |

A visited set prevents crawl loops. Only same-site pages are crawled, and `www.` is ignored when comparing hosts.

### Rate limiting

- At least 0.2 s between requests to the target site, shared across worker threads.
- If the site answers HTTP 429, the pace slows to between 0.5 s and 2 s per request.
- One active scan per browser session.
- At most 3 scans run at once per server, on a fixed pool of 3 worker threads. Up to 10 more wait in a queue, in arrival order; change this with `WEBCHECK_MAX_QUEUED_SCANS`. When 13 scans are active, new starts get HTTP 503 with `Retry-After: 30` and "The server is busy" until one finishes. A waiting scan can be cancelled, which removes it from the queue at once, so cancelled scans never take up queue space.
- At most 20 new scans per 10 minutes per client IP. Change this with `WEBCHECK_SCANS_PER_10_MIN`. A start refused because the server is busy doesn't count.
- Finished scans and their results are kept for **4 hours** after they finish (and the newest 200 at most), then removed. Queued and running scans are never removed.

### Non-intrusive behaviour

Only `GET` and `HEAD` requests are sent. Forms are never submitted, and nothing is exploited, brute-forced or authenticated.

### Protection of the WebCheck app itself

- Each browser session sees only its own scans and reports. Other sessions get a 404.
- State-changing requests must come from the same origin (Origin check against CSRF), and the session cookie is `SameSite=Lax`.
- WebCheck's own pages use a strict Content-Security-Policy (`script-src 'self'`), `X-Frame-Options: DENY` and `nosniff`.
- All data from scanned sites is escaped before it is displayed, in both the HTML and the PDF.

---

## Configuration (environment variables)

All settings are validated when the app starts. An invalid value stops it with a clear message. In production, an unsafe combination also stops it.

| Variable | Default | Purpose |
|---|---|---|
| `WEBCHECK_ENV` | `development` | `development`, `testing` or `production`. Production enforces the safety rules marked below. |
| `WEBCHECK_HOST` / `WEBCHECK_PORT` | `127.0.0.1` / `5000` | Address the development server listens on |
| `WEBCHECK_SECRET_KEY` | random at each start (development) | Session signing key. **Required in production** (32+ characters). Without it, sessions reset when the app restarts. Generate one with `python -c "import secrets; print(secrets.token_hex(32))"`. |
| `WEBCHECK_SECURE_COOKIES` | off; **always on in production** | Marks the session cookie Secure (HTTPS only) and sends `Strict-Transport-Security`. Setting it to `0` is **refused in production**: serve WebCheck over HTTPS, for example behind a TLS-terminating proxy. |
| `WEBCHECK_TRUST_PROXY` | `0` | How many trusted reverse proxies sit in front of the app (`1` = one proxy, as in v1.0; up to `5`). Client IPs are then taken from `X-Forwarded-For` through Werkzeug `ProxyFix`, ignoring spoofed values. |
| `WEBCHECK_SCANS_PER_10_MIN` | `20` | Scans each client IP may start per 10 minutes |
| `WEBCHECK_MAX_QUEUED_SCANS` | `10` | Scans that may wait for one of the 3 workers, server-wide (1–100). Beyond that, new starts get HTTP 503. |
| `WEBCHECK_WAKE_WAIT_SECONDS` | `90` | How long to wait for a sleeping site (a hosting cold start) before reporting it as temporarily unavailable (0–240) |
| `WEBCHECK_LOG_FORMAT` | `text`; **`json` in production** | `json` writes one JSON object per line, for log collectors |
| `WEBCHECK_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR`. Polling and static-file requests are logged at `DEBUG`. |
| `WEBCHECK_DEV_ALLOW_HOSTS` | empty | **For testing only.** A comma-separated list of hosts, such as `127.0.0.1`, that may bypass the private-address block. **Refused in production.** |
| `FLASK_DEBUG` | off | Set `1` for the Flask debugger (development only). **Refused in production.** |

### Logging

Logs go to standard error. Each line carries an `event` name and context fields:
- **requests:** `http_request` with the method, path (never the query string), status, duration and client address
- **scans:** `scan_queued`, `scan_started`, `scan_finished` (status, availability state, duration, pages, issues), `scan_failed` (with the traceback) and `scan_cancelled`
- **requests**, more fields: `route` (the matched route, such as `/api/scan/<scan_id>`) and `scan_id`
- **capacity:** `scan_rejected_busy` and `job_store_over_capacity`
- **security:** `scan_rate_limited`, `csrf_blocked`, `config_warning`

Every response has an `X-Request-ID` header, reusing a valid incoming one. The same ID appears in that request's log lines, including the `scan_queued` event, so a request can be traced to the scan it started.

**What is never logged.** Logs often travel further than the data, so `logging_config.py          Structured JSON/text logging with request ids
log_safety.py              Redaction of credentials, query strings and tokens before logging` sanitises everything before it's written:
- **removed:** credentials in URLs (`user:pass@`), query strings and fragments
- **replaced with `[redacted]`:** path segments that look like secrets. These include password-reset, invitation and API-key links, JWTs, UUIDs, long hex or random-looking IDs, e-mail addresses, `;jsessionid=` parameters, and any segment after a keyword such as `token`, `reset` or `invite`. Example: `https://shop.example/invite/[redacted]?[redacted]`.
- **also scrubbed:** `Bearer …` values and `password=…`, `token=…` or `"api_key": "…"` pairs in messages, extra fields and tracebacks. The development server's own request lines are scrubbed the same way.

Cookies and request bodies are never logged. Under gunicorn, keep its access log off (the default) or leave out the query string, because WebCheck's `http_request` event already records each request safely.

### Production

Scan jobs are kept in memory, so run **a single worker process** with several threads.

**Linux or macOS:**

```bash
pip install gunicorn
gunicorn -w 1 --threads 8 -b 0.0.0.0:8000 app:app
```

**Windows:**

```powershell
pip install waitress
waitress-serve --threads=8 --listen=0.0.0.0:8000 app:app
```

Put WebCheck behind HTTPS and start it in production mode:

```bash
export WEBCHECK_ENV=production
export WEBCHECK_SECRET_KEY="<64 hex characters from secrets.token_hex(32)>"
export WEBCHECK_TRUST_PROXY=1          # if a reverse proxy (nginx, a load balancer) is in front
gunicorn -w 1 --threads 8 -b 0.0.0.0:8000 app:app
```

For defence in depth, also block outbound traffic to private ranges with the host firewall.

`GET /healthz` returns `{"ok": true, "version": "1.1.0"}` for monitoring.

---

## JSON API

| Method & path | Description |
|---|---|
| `POST /api/scan` | Body: `{"url": "...", "options": {"max_pages": 20, "max_depth": 3, "check_external_images": false}}`. Only `url` is required; `options` is optional. Returns `202` with a scan id; `400` for invalid or blocked URLs; `429` when a per-session or per-IP limit is reached; `503` with `Retry-After` when the server's scan queue is full. |
| `GET /api/scan/<id>` | Status, progress and, once finished, the full result |
| `POST /api/scan/<id>/cancel` | Cancel a running scan. A partial result is kept. |
| `GET /api/scans` | Recent scans for this browser session |
| `GET /api/scan/<id>/report.pdf` | Download the PDF report |

---

## Project structure

```
app.py                     Flask routes only (pages, JSON API, PDF download), security headers, access log
config.py                  Validated settings (WEBCHECK_ENV, production safety rules)
logging_config.py          Structured JSON/text logging with request ids
jobs.py                    Scan jobs: fixed worker pool, bounded queue, per-session ownership, limits (thread-safe)
version.py                 Application version
pyproject.toml             Project metadata, pytest and ruff settings
requirements.txt           Runtime + test dependencies
requirements-dev.txt       Lint, audit and browser-test tools
.github/workflows/ci.yml   CI: lint, tests (Python 3.10–3.14), browser tests, dependency audit
LICENSE                    MIT licence
scanner/
  url_safety.py            URL validation, IP classification (incl. NAT64), SSRF rules
  pinned_connection.py     DNS-pinned HTTP(S) connections (anti DNS-rebinding), OS trust store
  http_client.py           Safe client: manual redirects, timeouts, bounded retries, rate limiter, size cap
  response_analysis.py     Recognises hosting-platform (Render) and bot-protection responses
  crawler.py               Same-site breadth-first crawler + HTML extraction
  website_checker.py       Availability states, cold-start wait, response time, HTTPS
  link_checker.py          Broken internal links
  image_checker.py         Broken images
  seo_checker.py           Titles, meta descriptions, alt text, JavaScript-rendered pages
  security_checker.py      Security headers
  findings.py              Finding / CheckResult models, severities, "why it matters" texts
  engine.py                Runs a full scan, time limit, assembles the result
reporting/
  pdf_report.py            ReportLab PDF (Unicode font, Arabic shaping)
  fonts/                   DejaVu Sans + licence
templates/                 base.html, index.html, 404.html
static/css, js, images     App styles, dashboard script, logo
static/vendor/             Bootstrap, Bootstrap Icons, Chart.js, fonts (+ licences)
reports/                   Saved PDF reports (deleted after 24 h)
docs/screenshots/          Screenshots used in this README
tests/                     pytest suite + local fixture website
  e2e/                     Browser smoke tests (Playwright)
```

The scanning logic in `scanner/` doesn't depend on Flask and can be used on its own:

```python
from scanner import prepare_url, run_scan, ScanOptions
result = run_scan(prepare_url("example.com"), ScanOptions.from_dict({"max_pages": 10}))
```

---

## Verification details

**Automated tests: 348 tests, all passing** (version 1.1.0, including the M0 review changes). Each run used a fresh copy of the project, a new virtual environment and `pip install -r requirements.txt`:

| Python | Result |
|---|---|
| 3.10.20 | 348 passed, 1 skipped (browser tests: Playwright not installed) |
| 3.11.18 | 348 passed, 1 skipped |
| 3.12.3 | 348 passed, 1 skipped |
| 3.13.18 | 348 passed, 1 skipped |
| 3.14.6 | 348 passed, 1 skipped |

The 7 browser tests passed locally with Playwright 1.63 and Chromium, and they run in CI on every push. Version 1.0.0 was also tested on the Python 3.15 beta; 1.1.0 wasn't.

The tests use a local fixture website and cover:
- scanning a valid site, and the page, depth and time limits
- invalid URLs and blocked private, internal and metadata destinations
- unreachable sites and a start page that returns 404
- broken links (404, 500, redirect loops, redirects to blocked destinations) and HTTP 429
- broken images, including soft 404s and the optional CDN check
- missing and empty titles, including the SVG-title case
- missing meta descriptions and missing alt attributes
- security headers rated Low only, and forms never submitted
- NAT64 classification, DNS-rebinding protection, pinned connections and HTTPS certificate checks with pinning
- the API flow (a scan starts with only a URL, with no ownership or permission step anywhere), session isolation, CSRF Origin check, rate limits and cancellation
- PDF generation and its text, including Arabic text and partial results, plus the availability diagnosis, request timeline, "why it matters" and locations
- **capacity** (v1.1): a fixed pool of 3 worker threads however many scans wait, an exact server-wide limit under 40 simultaneous starts, HTTP 503 with `Retry-After`, FIFO order, immediate cancellation of waiting scans (removed from the queue, which stays within its capacity and keeps FIFO order through hundreds of cancel-and-replace cycles, also when a worker is picking the job up at that moment), a worker pool that never exceeds 3 threads, even when scans are started while the pool is shutting down, workers that survive failing scans, and 4-hour retention counted from when a scan finishes
- **log sanitisation** (v1.1): credentials, query strings, tokens and secret-looking path segments never reach the logs, whether in access logs, scan events, tracebacks or development-server lines, in both JSON and text format
- **concurrency** (v1.1): one active scan per session under 10 simultaneous requests, exact rate limiting under concurrency, queued and running jobs never evicted, bounded rate-limit memory, and HTTP sessions closed after every scan
- **configuration and logging** (v1.1): production refuses to start without a secret, with Secure cookies switched off, or with the debugger or the test-only switch on; HSTS in production; proxy hop counts; request IDs; JSON access logs without query strings; scan lifecycle events
- **dependency guards** (v1.1): the urllib3 and requests internals that DNS pinning relies on still exist
- **hosting compatibility**, against local emulations of the platforms' documented behaviour:
  - a Render cold start (503 + `hibernate-pending-wake`) that is waited out, after which the scan continues; the regression test for the reported bug
  - a site that stays asleep, a failed wake-up, a suspended service and a service with no deploy
  - transient 502/503/504 that recover, and ones that don't
  - `Retry-After`, an HTTP 500, a dropped connection, and transient errors on inner pages and links
  - Cloudflare challenges (403 and 503), which are reported and not retried
  - 401, 403, 404, 418 and 429, DNS failure and connection refused, each mapped to its own state
- request headers are honest: no browser imitation
- certificates are verified with the OS trust store, which still rejects untrusted certificates
- exact locations (line numbers and snippets) for links, images, titles and alt text, a "why it matters" text on every finding, and detection of JavaScript-rendered pages

**Manual end-to-end check in a real browser (Chromium):**
- every dashboard workflow: validation errors, blocked URLs, scan, progress, results, filters, search, row details, PDF download from the button, recent scans, cancel, unreachable site, re-scan and the CDN option
- the new detail view ("why it matters", exact location with line number and snippet) and the availability diagnosis: a cold start that wakes up, one still asleep, bot protection and a persistent server error
- layouts at desktop (1440 px), tablet (820 px) and mobile (390 px) widths, with no horizontal overflow and no JavaScript errors

**Not verified, and why:**
- **Real internet sites, including `emergency-crisis-management-platform.onrender.com`, real Render and real Cloudflare.** The development environment had no direct internet access, so `onrender.com` couldn't be reached. Their behaviour is emulated from documentation and public reports (see [Case study](#case-study-http-503-from-a-render-hosted-site)), and DNS answers such as the NAT64 ones from the bug report are simulated. **Run a scan of your real site before the presentation** (see [Live demo checklist](#live-demo-checklist-for-presentations)).
- **Windows.** Everything was run on Linux. The code uses only cross-platform Python, and the dependencies publish Windows wheels, but it hasn't been run on Windows. On Windows, the test for a refused connection may take a few seconds longer.
- **A real NAT64/DNS64 network.** The address classification and pinning logic are tested; an actual connection through a NAT64 gateway was not.

---

## Known limitations

- **JavaScript isn't executed.** WebCheck analyses the HTML the server returns, as most crawlers and link previews do. For single-page apps (React, Vue and so on) that build their links and content in the browser, only the initial HTML shell is analysed, so fewer pages, links and images are found. WebCheck **detects** this situation and explains it with an informational "JavaScript-rendered page" finding.
- Line numbers refer to the HTML as the server sent it (what Ctrl+U shows), not to template or source files in your project.
- **External links aren't checked** (by design in this version). External images are checked only when you enable the option.
- **`robots.txt` isn't read.** Crawl rules aren't consulted. The page limit, depth limit, 5-minute cap and rate limiting keep the load on a site low.
- `srcset` / `<picture>` sources, CSS background images and `<link>` assets aren't checked.
- Security headers are checked on the start page only.
- Scans and recent results live in memory. They are lost when the app restarts, and they need a single worker process.
- In the PDF, Arabic and Hebrew text is shaped and ordered correctly within lines. Complex scripts that need other shaping engines (for example Indic scripts) may not display correctly.

---

## Live demo checklist (for presentations)

1. **Wake up free-hosted demo sites first.** On Render's free tier, open the site in a browser about 1–2 minutes before presenting. WebCheck can also wait out a cold start itself (up to 90 s), but a warm site makes the demo faster. During the demo, the cold-start diagnosis is itself a good feature to show.
2. **Run one scan of the real site on the presentation computer and network beforehand.** This confirms that the network allows direct outbound HTTPS (WebCheck doesn't use proxy settings) and that the site isn't behind a bot-protection challenge.
3. Start WebCheck with `python app.py` and open http://127.0.0.1:5000. The app makes no CDN or internet calls of its own, so it works on restricted networks too.
4. Good things to show:
   - the progress panel and the charts
   - filtering by severity
   - expanding a broken link to show **why it matters** and its **exact location** (page, line number, HTML snippet)
   - the availability diagnosis
   - the PDF export
5. If the venue network blocks direct connections, scan the bundled demo site instead: run `python tests/fixture_site.py 8765`, start the app with `WEBCHECK_DEV_ALLOW_HOSTS=127.0.0.1` (PowerShell: `$env:WEBCHECK_DEV_ALLOW_HOSTS="127.0.0.1"; python app.py`), and scan `http://127.0.0.1:8765/`. That site has known broken links, broken images and missing titles. `http://127.0.0.1:8765/host/render-sleep?k=demo1&n=2` demonstrates the cold-start handling. Use a new `k` value, such as `demo2`, to make it sleep again.

---

## License

WebCheck is released under the [MIT License](LICENSE). Copyright © 2026 Malik Ahmed Almarshadi.

## Third-party licences

- **Bootstrap:** MIT.
- **Bootstrap Icons:** MIT.
- **Chart.js:** MIT.
- **Inter and JetBrains Mono:** SIL Open Font License.
- **DejaVu Sans:** Bitstream Vera licence. Its changes are in the public domain.

The licence files are in `static/vendor/*/` and `reporting/fonts/`.
