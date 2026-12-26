# Changelog

## 1.1.0 – M0 Stabilisation (unreleased, branch `feature/m0-stabilisation`)

No change for users and no breaking API change. (One addition: the API can now answer `503` when the server's scan queue is full.) This release fixes the bugs found in the Phase 1 audit and adds the engineering foundation (CI, configuration, logging) that later milestones build on.

### Fixed
- **W1: concurrent scan starts.** Simultaneous requests from one browser session could start several scans, although only one is allowed; 10 at once all succeeded. The session check, rate limit, job creation and insert now happen atomically.
- **W2: active jobs evicted.** Once more than 200 jobs were stored, the oldest job was removed even while it was still queued or running, and its owner got "Scan not found". Only finished jobs are now removed, oldest first. Retention counts from when a job finishes.
- **W9: HTTP connections left open.** Each scan left its HTTP sessions open (8 of 8 in a test scan) until garbage collection. The client now tracks every session, `close()` releases them, and every scan closes its client.
- **W12: rate limiting.**
  - Per-IP counters are swept every 60 s instead of growing forever.
  - A rejected start no longer uses up quota.
  - `WEBCHECK_TRUST_PROXY` accepts a number of proxy hops (`1` keeps the old meaning).
- **Threads for waiting scans.** Each accepted scan used to get its own thread, which waited for one of 3 slots, so the number of waiting threads had no limit. Scans now run on a fixed pool of 3 worker threads. At most 10 more wait in a queue (`WEBCHECK_MAX_QUEUED_SCANS`, 1–100), in arrival order.
  - When the server is full, `POST /api/scan` returns **503** with `Retry-After: 30`; the busy error subclasses the existing limit error, and per-session and per-IP limits still return 429.
  - A busy rejection doesn't use up rate-limit quota.
  - Cancelling a waiting scan removes it from the pending queue at once. The queue is a FIFO list guarded by the manager lock instead of `queue.Queue`, so cancelled scans can't pile up in it: before, 200 cancel cycles left 200 objects in a 2-place queue. Order is kept, and cancelling while a worker picks the job up is safe.
  - The worker pool never exceeds its size. Before, a scan started while the pool was shutting down created a second pool next to the old one: 2 scans ran at once with a pool of 1, and 11 worker threads were seen for a pool of 2. Workers now leave the pool only when they decide to exit, under the manager lock. A replacement waits until the exiting thread has ended, and a start during shutdown cancels the shutdown.
- **W16: truncated labels.** Stat-card labels such as "Pages scanned" were cut off at desktop widths. They now wrap, and the cards keep equal heights.

### Added
- **`config.py`.** All settings are validated at start-up. With `WEBCHECK_ENV=production` the app refuses to start:
  - without a 32+ character `WEBCHECK_SECRET_KEY`
  - with `WEBCHECK_SECURE_COOKIES=0`; cookies are always Secure in production
  - with `FLASK_DEBUG=1`
  - with the test-only `WEBCHECK_DEV_ALLOW_HOSTS`

  Production also defaults to JSON logs.
- **Security headers.** `Strict-Transport-Security` when cookies are Secure, plus `Permissions-Policy` and `Cross-Origin-Opener-Policy`.
- **Structured logging** (`logging_config.py`), in JSON or text, with `X-Request-ID` correlation:
  - an access log that never includes query strings
  - scan lifecycle events
  - rate-limit and CSRF rejections
  - configuration warnings
- **Log sanitisation** (`log_safety.py`). Nothing sensitive in URLs is written to the logs:
  - credentials, query strings and fragments are dropped
  - secret-looking path segments are replaced with `[redacted]`: reset and invitation links, API keys, JWTs, UUIDs, long hex or random IDs, e-mail addresses, session parameters, and segments after `token`, `reset` or `invite`
  - `Bearer` values and `password=…`-style pairs are scrubbed from messages, fields and tracebacks
  - the development server's request lines are scrubbed too
  - access-log entries now carry the matched `route` and the `scan_id`
- **GitHub Actions CI:** ruff lint, tests on Python 3.10–3.14, browser tests in Chromium, and a `pip-audit` dependency scan with one documented, time-limited exception (Pillow advisory GHSA-rr9w-vmjp-9cg9, which WebCheck can't reach).
- **Browser smoke tests** in the repository (`tests/e2e`, Playwright).
- **Concurrency regression tests.** 6 of them fail on 1.0.0.
- **Configuration and logging tests**, and **guard tests** for the library internals that DNS pinning relies on.
- **`pyproject.toml`** (pytest and ruff settings) and **`requirements-dev.txt`**.

### Changed
- **`urllib3` pinned to `<3`.** DNS pinning extends urllib3 2.x internals.
- **Four lint findings fixed.** None changes behaviour.
- **Job retention.** It stays **4 hours**, as in 1.0.0; it now counts from when a scan finishes instead of when it started, and is documented and covered by a test.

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
