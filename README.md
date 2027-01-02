<p align="center">
  <img src="static/images/logo.svg" alt="WebCheck logo" width="84" height="84">
</p>

<h1 align="center">WebCheck</h1>
<p align="center"><b>Automated Website Quality Scanner</b> – find broken links, broken images, missing metadata, weak security headers and availability problems on any public website, with the exact location of every issue, why it matters and how to fix it.</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%20–%203.14-3776AB?logo=python&logoColor=white">
  <img alt="Flask" src="https://img.shields.io/badge/Flask-3.x-000000?logo=flask&logoColor=white">
  <img alt="Tests" src="https://img.shields.io/badge/tests-568%20passing-2ea44f">
  <img alt="Browser tests" src="https://img.shields.io/badge/browser%20tests-7%2F7-2ea44f">
  <img alt="Version" src="https://img.shields.io/badge/version-2.0.0a1-3b82f6">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue">
</p>

---

## Documentation

Installation `docs/INSTALL.md` · production deployment `docs/DEPLOYMENT.md` · configuration
`docs/CONFIGURATION.md` · administrators `docs/ADMIN_GUIDE.md` · users `docs/USER_GUIDE.md` · troubleshooting
`docs/TROUBLESHOOTING.md` · backup and recovery `docs/BACKUP_RECOVERY.md` · incidents
`docs/INCIDENT_RESPONSE.md` · security policy `docs/SECURITY_POLICY.md` (design and reviews: `docs/SECURITY.md`) ·
upgrades `docs/UPGRADE.md` · building and verifying the images `docs/IMAGE_BUILD.md` · monitoring `docs/MONITORING.md` · operations `docs/OPERATIONS.md` · what still prevents
a production release `docs/PRODUCTION_READINESS.md`.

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
- **Extended testing per website (with a database)**, configured in the website's *test profile*:
  - **safe security probes:** cookie attributes, CORS, TLS, information disclosure, reflected input (XSS indicators) and database errors (SQL injection indicators), with harmless markers only;
  - **API testing** from an OpenAPI 3 / Swagger 2 JSON document: status codes, response schemas, unauthenticated access to secured operations, malformed input, timings. Only GET, HEAD and OPTIONS unless an admin explicitly allows data-changing tests;
  - **authenticated testing** with a credential from the encrypted vault (form sign-in, Basic, bearer, header or cookie), including paths the account must not reach;
  - **isolated browser checks** (console errors, failed resources, forms, CSRF indicators, session cookies) in a sandbox with no network route except a policy-checked proxy. Local test targets only until real-target testing is approved;
  - **front-end asset audit:** third-party hosts, Subresource Integrity, known-vulnerable libraries, licences;
  - every check labelled **automated**, **partial** (a person confirms) or **manual**, with its OWASP mapping. Testing practices aligned with ISTQB principles and OWASP security guidance; WebCheck is not certified by ISTQB or OWASP.
- **Evidence, review and retest:** masked screenshots, page HTML, console, network and API logs per scan; findings can be confirmed, marked false positive or accepted risk (with a reason) or fixed, and the next scan verifies or reopens each fix.
- **HTML and PDF reports** with an executive summary, scope, coverage, comparison with the previous scan, retest outcome, evidence index and limitations.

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

The suite has 568 tests. It starts its own local test website with deliberate problems, so it needs no internet access.
- The 9 browser tests run only when Playwright is installed.
- The 169 database tests (including the 2 platform browser tests) run only when a PostgreSQL test database is given. Without one they're skipped, and the rest of the suite still runs (399 tests).

To run the database tests, point them at an empty database whose name ends in `_test`. The suite rebuilds that database's schema and empties its tables, and refuses any database with another name:

```bash
createdb webcheck_test
WEBCHECK_TEST_DATABASE_URL="postgresql://user:password@localhost/webcheck_test" python -m pytest -q
```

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

## Quality platform (PostgreSQL)

> ⚠️ **Not production-ready for authenticated browser testing.** Browser automation is not built and must not be enabled, and no internal target may be approved or connected, until the gate in [docs/SECURITY.md](docs/SECURITY.md#gate-before-authenticated-browser-testing) is complete and independently tested. Open findings: [issue #3](https://github.com/malik-almarshdi/WebCheck/issues/3).

Version 2.0 adds a **Website Quality Intelligence Platform** on top of the scanner. It's switched on by setting `WEBCHECK_DATABASE_URL`; without it, WebCheck works exactly as in v1.1 (anonymous, in memory).

### Set-up

```bash
# 1. A PostgreSQL 13+ database (14+ recommended)
createdb webcheck
export WEBCHECK_DATABASE_URL="postgresql://webcheck:<password>@localhost:5432/webcheck"

# 2. Create or upgrade the schema (run again after every update)
python -m webcheck migrate

# 3. Start WebCheck as usual (it runs its own scan workers in development)
python app.py
```

The app refuses to start if the database is unreachable, or if its schema isn't at the latest migration, and says how to fix it. `python -m webcheck current` shows the schema version.

Registration is **closed by default in production**. Create accounts from the server instead. The password is read from `WEBCHECK_NEW_USER_PASSWORD` or asked for without echo, and is never passed on the command line:

```bash
python -m webcheck create-user maryam@saha.example
python -m webcheck grant-admin  security-lead@saha.example   # platform administrator (approves internal targets)
python -m webcheck deactivate-user leaver@saha.example       # blocks sign-in and ends every session at once
python -m webcheck grant-app-role webcheck_app               # with the owner's URL: the app role's grants
python -m webcheck grant-worker-role webcheck_worker         # with the owner's URL: the scan workers' role
python -m webcheck worker --threads 3                        # a scan worker service (as the worker role)
python -m webcheck verify-db                                 # read-only check of schema, RLS, triggers and roles
```

All of these are recorded in the audit trail. Security model, browser isolation requirements and pending decisions: [docs/SECURITY.md](docs/SECURITY.md).

### Deploying to production

- **Install:** `python -m pip install --require-hashes -r requirements-lock.txt` (CPython 3.12): runtime packages only, each pinned with its hashes.
- **Three database roles:** run migrations as the owner; the web app as a separate role (`grant-app-role`: only INSERT and SELECT on the audit trail, subject to row-level security); the scan workers as a third role (`grant-worker-role`). Production refuses to start if the app's role could alter the audit trail or bypass row-level security, and the worker refuses a role that is not registered for it ([docs/SECURITY.md](docs/SECURITY.md)). Setting `WEBCHECK_APP_DB_ROLE` and `WEBCHECK_WORKER_DB_ROLE` makes `migrate` re-apply both roles' grants.
- **Scan workers:** run `python -m webcheck worker` as its own service (as many processes as needed). In production the web app runs none itself (`WEBCHECK_EMBEDDED_WORKERS=0`). Scans wait in PostgreSQL, so a restart loses nothing ([docs/WORKER_ARCHITECTURE.md](docs/WORKER_ARCHITECTURE.md)).
- **Backups:** `pg_dump --format=custom` plus point-in-time recovery; restore and check with `verify-db` as in [docs/OPERATIONS.md](docs/OPERATIONS.md).
- **HTTPS:** serve WebCheck over HTTPS. In production the session cookie is `__Host-session`: Secure, HttpOnly, SameSite=Lax, valid only for this host. Sessions are kept on the server: one ends 7 days after sign-in or after 24 hours unused, and signing out ends it at once, even for a copied cookie.
- **Reverse proxy:** behind one, set `WEBCHECK_TRUST_PROXY` to the number of proxies, and make sure WebCheck can't be reached directly. Otherwise every user shares the proxy's address for rate limits; WebCheck logs a warning when it sees forwarded headers without a trusted proxy.
- **Sign-in required:** in production with a database, the scanner and its API need sign-in by default, like the rest of the platform. `WEBCHECK_REQUIRE_LOGIN=0` opens the scanner to visitors (with a start-up warning).
- **Remote database:** use `?sslmode=require` (or `verify-full`) in `WEBCHECK_DATABASE_URL`. Production start-up warns about this, about open registration and about anonymous scanning.
- **Several processes:** gunicorn with several workers, `--preload` included, is supported:
  - sign-in limits, monitoring, alerts and the scan queue are coordinated through the database
  - each worker opens its own database connections and starts its own maintenance thread
  - the per-user, per-website and server-wide scan limits (`WEBCHECK_MAX_ACTIVE_SCANS`) hold across all processes
  - a scan can be cancelled through any process
- **Migrations:** `python -m webcheck migrate` takes a database lock, so several instances may run it at once.

  Example: `gunicorn -w 2 --threads 8 -b 0.0.0.0:8000 app:app`.

### What it adds

- **Accounts.** Register, sign in and sign out.
  - Passwords are stored only as scrypt hashes (N=2^15, r=8, p=3, an OWASP-equivalent setting) and need at least 10 characters; common passwords are refused. Older hashes are upgraded at the next sign-in.
  - Rate limits are stored in PostgreSQL, so they hold across every process:
    - each e-mail address is refused while it has 10 failed sign-ins in the last 15 minutes (an exact count; each attempt is reserved before the password is checked, so concurrent attempts can't exceed it, and refused attempts don't extend the lock)
    - each IP address may try 30 sign-ins per 10 minutes and 10 sign-ups per hour
  - The lockout counts failures per address whether or not an account exists, so it doesn't reveal which addresses have accounts. Counters store HMAC keys, never raw IP or e-mail addresses.
  - Every form carries a CSRF token.
  - Sessions are kept on the server. "Sign out everywhere" ends all of a user's sessions, and users can see and end their sessions (`/api/account/sessions`).
  - Anonymous scans made in a browser just before signing in move into the account.
- **Projects and roles.** Websites belong to projects. Each account has a personal project; team projects have members who are viewers, testers, admins or owners. One permission table decides every action ([`webcheck/policy.py`](webcheck/policy.py)). Non-members get "not found", which also hides that something exists; members whose role is too low get "not allowed" (403). Anonymous scans stay tied to their browser session, as in v1.1. (Projects and members are managed through the JSON API for now; the pages use the personal project.)
- **Audit trail.** Sign-ins, sign-outs, account, project, membership, website, scan and target changes, and refused actions are recorded in an append-only table. Project admins see their project's events; platform administrators see all of them.
- **Internal targets.** A project admin can request access to an internal staging host. A platform administrator other than the requester approves it, for at most 90 days. Nothing is approved by default, and nothing connects to internal targets yet: this is the groundwork for isolated browser testing ([docs/SECURITY.md](docs/SECURITY.md)).
- **Websites.** Add up to 50 websites per project, rename them or delete them. A website's address is checked against the same SSRF rules as a scan when it's added, and again before every scan.
- **Monitoring.** Daily or weekly scheduled scans per website, which can be turned on or off. The scheduler:
  - runs in every process and claims due websites with `FOR NO KEY UPDATE SKIP LOCKED`
  - never starts two overlapping scans of one website (also enforced by a partial unique index)
  - leaves two queue places free for people scanning by hand
  - defers instead of skipping when the server is busy
- **Health Score (0–100).**
  - **Inputs:** computed only from the scanner's own findings, never estimated. A category whose checks didn't run is shown as "not measured".
  - **Weights:** Availability 30, Performance 15, SEO 15, Accessibility 15, Security headers 10, Links & images 15.
  - **Deductions:** each category starts at 100 and loses fixed points per finding: critical 40, high 25, medium 10, low 3. One issue type can cost at most twice its severity's points.
  - **Unavailable site:** it scores 0, and the reason is shown.
  - The full definition is in [`webcheck/scoring.py`](webcheck/scoring.py).
- **History.** Each scan is compared with the previous one of the same website: **new**, **resolved** and **recurring** issues, with the date each recurring issue was first seen. Issues are matched by a fingerprint that ignores line numbers, so editing a page doesn't make old problems look new. A trend chart shows the score and open issues over time.
- **Recommendations.** One per issue type, saying what it is, why it matters, how to fix it and where. They're ordered by how many score points each fix gives back, computed by re-scoring the scan without that issue type. No external AI service is used.
- **Alerts.** In-app notifications, with an unread count in the navigation bar:
  - when a website goes down or comes back
  - when new critical or high-severity issues appear

  Duplicates are impossible at the database level, and the same issue isn't alerted again within 7 days.
- **Dashboard.** Average health, availability, open, new and resolved issues, monitoring status, the trend over 30 days, recent scans and unread alerts. Each figure's definition is in [`webcheck/dashboard.py`](webcheck/dashboard.py).

### Data model

| Table | Holds |
|---|---|
| `users` | Accounts: e-mail (unique regardless of letter case), scrypt hash, lockout fields, `is_platform_admin` |
| `projects`, `project_members` | Projects (one personal project per user) and each member's role |
| `user_sessions` | Server-side sessions: token hash, expiry, last use, revocation |
| `audit_events` | Append-only security audit trail |
| `internal_targets` | Requested and approved internal hosts, with networks, ports and expiry |
| `websites` | Each project's websites and their monitoring settings (`monitoring_enabled`, `monitoring_frequency`, `next_scan_at`) |
| `scans` | Every scan: owner (a user, or an anonymous session), website, trigger (`manual` or `scheduled`), status, heartbeat and lease (the process holding it), the full engine result as JSONB (so the PDF and the results view work unchanged), summary columns and the health score with its formula version |
| `findings` | One row per finding, with its fingerprint (for comparison across scans) |
| `notifications` | In-app alerts; `dedupe_key` is unique per user |
| `alerted_issues` | When each issue of a website was last alerted (no repeats within 7 days) |
| `rate_limits` | Shared rate-limit counters (sliding window); keys are HMACs |
| `scan_workers` | Live scan workers (host, threads, last seen) |
| `project_membership_events` | Append-only history of membership changes (the two-person approval rule reads it) |
| `webcheck_system_roles` | Database roles row-level security treats as system roles (the scan workers) |

The schema is created and changed only by the Alembic migrations in `migrations/versions/`, `0001` to `0019`. Each can be downgraded; a downgrade that would lose data refuses before changing anything, and a test checks that the models and migrations match. Row-level security on every project table (migration `0015`) makes PostgreSQL enforce project isolation too ([docs/SECURITY.md](docs/SECURITY.md)).

### Reliability

- **Saved before shown as finished.** A finished scan is saved before it's shown as finished, so a scan that reads "completed" is already stored. A database error when a scan starts refuses the start with HTTP 503 and leaves nothing behind. An error while saving, scoring or alerting is logged and never breaks the scan itself.
- **Durable queue.** A started scan is a `queued` row in PostgreSQL, so restarting the web app or a worker loses nothing. Workers claim scans with `FOR UPDATE SKIP LOCKED` (manual before scheduled), so no scan runs twice.
- **Crashes and restarts.** The worker running a scan keeps a heartbeat and a lease on it. A scan whose heartbeat stops for 5 minutes goes back to the queue, and fails after 3 attempts. A worker that stalled and wakes up after that stops its scan and never overwrites the recovered result. SIGTERM stops a worker cleanly: it stops claiming, gives running scans up to 60 s and puts the rest straight back in the queue.
- **Cancel** reaches a scan on any worker within about a second; a queued scan is cancelled at once.
- **No deadlock between deleting a website and saving its scan** (both lock the website first).
- **Timeouts.** Database sessions use `lock_timeout = 10s` and `statement_timeout = 60s`, so a lock conflict or a runaway query raises an error instead of hanging.
- **Failed saves are retried.** If the database is briefly unreachable when a scan finishes, the result is kept in memory and the worker retries the save; meanwhile its lease is renewed, so the scan isn't mistaken for a crashed one.
- **Forked workers.** Workers created by fork (`gunicorn --preload`) never reuse their parent's database connections.

---

## Testing and verification

### Automated tests: 1168 tests, all passing (final verification pass, `da914e2`)

```bash
python -m pytest -q
```

The suite starts its own local test website with deliberate problems, so it needs **no internet access**.

Version 2.0.0a3 was tested on each Python version in its own virtual environment (`pip install -r requirements.txt`) against PostgreSQL 16.15, with the database tests required and separate application and worker database roles (`WEBCHECK_TEST_APP_DATABASE_URL`, `WEBCHECK_TEST_WORKER_DATABASE_URL`):

| Python | Result |
|---|---|
| 3.10 | 911 passed, 16 skipped |
| 3.11 | 911 passed, 16 skipped |
| 3.12 | 911 passed, 16 skipped |
| 3.13 | 920 passed, 14 skipped (browser tests included) |
| 3.14 | 911 passed, 16 skipped |

Two skips are the browser test modules, which skip themselves when Playwright isn't installed. Fourteen tests need a superuser owner role (they create roles, role memberships and cluster-wide settings to prove the start-up checks refuse them); they run in CI, whose owner role is a superuser, and skip otherwise. With Playwright and Chromium installed and a superuser owner, the full suite gives **934 passed**. The restore drill needs `pg_dump` and `pg_restore` and skips without them.

P0 regression tests (each reproduces a confirmed issue or pins a new control):
`test_projects_roles.py` (roles, policy, audit), `test_egress_targets.py` (egress policy, target approvals),
`test_sessions_revocation.py` (copied-cookie revocation), `test_lock_io.py` (database I/O under the job lock),
`test_worker_leases.py` (leases, cross-process cancel), `test_route_coverage.py` (audit and role checks generated from the URL map), `test_review_round2.py` (fixes from the independent review), `test_p0_hardening.py` (hashing, defaults, CSP,
development bypass, concurrent migrations).

P1 tests: `test_queue_p1.py` (durable queue across processes and real worker processes: SIGTERM, SIGKILL recovery, caps, cancel, N-09 deadlock),
`test_rls_p1.py` (row-level security as the real roles, with the application's project filters removed), `test_issue3_p1.py` (the issue #3 findings), `test_review_p1.py` (the independent review of P1),
`test_restore_drill.py` (dump, restore, `verify-db`), `test_locks.py` (production and test locks agree).

### Browser tests: 9/9 passed

`tests/e2e/test_platform_smoke.py` drives the quality platform in headless Chromium (2 tests). In one session it signs up, adds a website, scans it twice, then checks:
- the score, breakdown, changes, recommendations and trend chart
- turning monitoring on
- the dashboard and notifications
- no JavaScript or Content-Security-Policy errors anywhere
- no horizontal overflow on desktop or mobile

`tests/e2e/test_ui_smoke.py` drives the anonymous scanner in headless Chromium (7 tests). It checks:
- the page loads with no JavaScript errors
- input validation, and server-side blocking of a private address
- a full scan of the demo site, the exact location of a broken link, the PDF download and the recent-scans list
- stat-card labels aren't cut off at 1440, 1680 and 1920 px (a regression test)
- the mobile layout (390 px) has no horizontal overflow

They run in CI on every push. To run them locally, install `requirements-dev.txt` and Chromium. (The v1.0 release was also checked with a longer 40-step browser script during development; that script isn't in the repository.)

### Continuous integration

GitHub Actions (`.github/workflows/ci.yml`) runs these jobs on every push and pull request:
- **lint:** ruff
- **test:** the full suite on Python 3.10 to 3.14, against a PostgreSQL 16 service (pinned by digest) with separate app and worker roles; a missing database fails the job
- **locked:** the suite installed from the hash-locked test lock; also checks the production lock installs without test packages
- **e2e:** the browser tests in Chromium, also with PostgreSQL; a missing browser fails the job
- **audit:** `pip-audit` for known vulnerabilities in the dependencies and both locks, plus a CycloneDX SBOM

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
- State-changing requests must come from the same origin (Origin check against CSRF), the JSON API refuses form-type bodies (415), and the session cookie is `SameSite=Lax`.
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
| `WEBCHECK_EXTRA_CA_FILE` | empty; **refused in production** | One more certificate authority (PEM) trusted by scans and the isolated browser: the private CA of an isolated test lab. Certificate checking is never turned off. |
| `WEBCHECK_TLS_CERT` / `WEBCHECK_TLS_KEY` | empty; **refused in production** | The development server serves HTTPS with this certificate and key (the self-test and presentation labs). Production terminates TLS at its web server or proxy. |
| `WEBCHECK_BRAND_SUFFIX` / `WEBCHECK_BRAND_TAGLINE` | empty | Optional text beside the WebCheck name in the app and the reports (for example a company name in a demonstration). A presentation setting, not a statement of adoption. |
| `WEBCHECK_TRUST_PROXY` | `0` | How many trusted reverse proxies sit in front of the app (`1` = one proxy, as in v1.0; up to `5`). Client IPs are then taken from `X-Forwarded-For` through Werkzeug `ProxyFix`, ignoring spoofed values. |
| `WEBCHECK_SCANS_PER_10_MIN` | `20` | Scans each client IP may start per 10 minutes |
| `WEBCHECK_MAX_QUEUED_SCANS` | `10` | Scans that may wait for one of the 3 workers, server-wide (1–100). Beyond that, new starts get HTTP 503. |
| `WEBCHECK_MAX_ACTIVE_SCANS` | `3` + `WEBCHECK_MAX_QUEUED_SCANS` | With a database: queued + running scans across all processes (1–1000). Beyond that, new starts get HTTP 503. |
| `WEBCHECK_EMBEDDED_WORKERS` | `3`; **`0` in production** | With a database: scan worker threads inside each web process (0–32). With 0, run `python -m webcheck worker` separately (a warning is logged). |
| `WEBCHECK_WORKER_DATABASE_URL` | empty | The scan workers' role, for workers embedded in the web process (row-level security lets it see every project). Never printed. |
| `WEBCHECK_APP_DB_ROLE` / `WEBCHECK_WORKER_DB_ROLE` | empty | For `migrate` (re-applies these roles' grants) and `verify-db` (checks them) |
| `WEBCHECK_WAKE_WAIT_SECONDS` | `90` | How long to wait for a sleeping site (a hosting cold start) before reporting it as temporarily unavailable (0–240) |
| `WEBCHECK_LOG_FORMAT` | `text`; **`json` in production** | `json` writes one JSON object per line, for log collectors |
| `WEBCHECK_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR`. Polling and static-file requests are logged at `DEBUG`. |
| `WEBCHECK_DEV_ALLOW_HOSTS` | empty | **For testing only.** A comma-separated list of hosts, such as `127.0.0.1`, that may bypass the private-address block, and then only to reach **loopback** addresses. **Refused in production**, and ignored whenever `WEBCHECK_ENV=production`. |
| `FLASK_DEBUG` | off | Set `1` for the Flask debugger (development only). **Refused in production.** |
| `WEBCHECK_DATABASE_URL` | empty | PostgreSQL URL (`postgresql://user:password@host:5432/db`). Turns on the quality platform: accounts, websites, history, monitoring and alerts. It's never printed or logged. |
| `WEBCHECK_REGISTRATION` | `open`; **`closed` in production** | `closed` hides the sign-up page; create accounts with `python -m webcheck create-user`. |
| `WEBCHECK_REQUIRE_LOGIN` | on in production with a database; otherwise off | `1` requires signing in for the scanner and its API too: no anonymous scanning. Needs `WEBCHECK_DATABASE_URL`. `0` allows anonymous scanning. |
| `WEBCHECK_<NAME>_FILE` | — | Any `WEBCHECK_*` variable can be read from a file instead (Docker/Kubernetes secrets, systemd credentials); setting both is refused. |
| `WEBCHECK_BROWSER_MANIFEST` | empty | Path of the browser build manifest (`python -m webcheck browser-manifest write PATH`); browser runs refuse to start when the installed browser differs (SEC-06). |
| `WEBCHECK_MONITORING_TOKEN` | empty | Bearer token (32+ characters) for `/healthz/details` and `/metrics`; public `/healthz` shows only ok/status. |
| `WEBCHECK_PUBLIC_URL` | empty | The `https://` address of this installation, used in e-mailed and one-time links. Needed for e-mail and single sign-on. |
| `WEBCHECK_REQUIRE_MFA` | `off`; **`admins` in production** | `admins` or `all`: those accounts must use two-step sign-in (TOTP). |
| `WEBCHECK_MAIL_BACKEND` | `none` | `smtp` (with `WEBCHECK_SMTP_HOST`, `_PORT`, `_USER`, `_PASSWORD`, `_TLS`, `WEBCHECK_MAIL_FROM`) for invitations and password resets; `file` (development, `WEBCHECK_MAIL_DIR`). Without e-mail, links are shown once to the person who created them. |
| `WEBCHECK_OIDC_ISSUER` / `_CLIENT_ID` / `_CLIENT_SECRET` | empty | OpenID Connect single sign-on; optional `WEBCHECK_OIDC_ALLOWED_DOMAINS`, `WEBCHECK_OIDC_AUTO_CREATE`, `WEBCHECK_OIDC_LABEL`, and `WEBCHECK_PASSWORD_LOGIN=0` to turn password sign-in off. |

The complete reference, with production requirements, is `docs/CONFIGURATION.md`.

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

`GET /healthz` returns `{"ok": true, "version": "2.0.0a1"}` for monitoring. With a database configured it also reports `"database": "ok"`, and answers 503 if the database is unreachable.

---

## JSON API

| Method & path | Description |
|---|---|
| `POST /api/scan` | Body: `{"url": "...", "options": {"max_pages": 20, "max_depth": 3, "check_external_images": false}}`. Only `url` is required; `options` is optional. Returns `202` with a scan id; `400` for invalid or blocked URLs; `429` when a per-session or per-IP limit is reached; `503` with `Retry-After` when the server's scan queue is full. |
| `GET /api/scan/<id>` | Status, progress and, once finished, the full result |
| `POST /api/scan/<id>/cancel` | Cancel a running scan. A partial result is kept. |
| `GET /api/scans` | Recent scans for this browser session |
| `GET /api/scan/<id>/report.pdf` | Download the PDF report |

With the quality platform on, these endpoints need a signed-in session. Errors are JSON; another user's ids answer 404.

| Method & path | Description |
|---|---|
| `GET` / `POST /api/websites` | List your websites, with their latest scan and monitoring settings, or add one: `{"url": "...", "name": "..."}` |
| `GET` / `PATCH` / `DELETE /api/websites/<id>` | Read, change (`name`, `url`, `monitoring: {"enabled": true, "frequency": "daily"}`) or delete a website, together with its history |
| `POST /api/websites/<id>/scan` | Scan now (`202`; `429` if a scan of it is already running) |
| `GET /api/websites/<id>/scans` | Scan history (`?limit=` up to 100) |
| `GET /api/websites/<id>/health` | Latest score breakdown, changes since the previous scan, trend and recommendations |
| `GET /api/websites/<id>/scans/<scan>/changes` | New, resolved and recurring issues for one scan |
| `GET /api/websites/<id>/recommendations` | Ranked recommendations for the latest scan |
| `GET /api/dashboard` | Everything on the dashboard |
| `GET /api/notifications` | Your alerts (`?unread=1`), with the unread count |
| `POST /api/notifications/<id>/read`, `POST /api/notifications/read-all` | Mark alerts as read |
| `GET` / `POST /api/projects` | Your projects and your role in each, or create one: `{"name": "..."}` |
| `GET` / `PATCH /api/projects/<id>` | Read or rename (owner) a project |
| `GET` / `POST /api/projects/<id>/members` | List members, or add one (owner): `{"email": "...", "role": "viewer|tester|admin|owner"}` |
| `PATCH` / `DELETE /api/projects/<id>/members/<user>` | Change a role (owner), or remove a member (owner; anyone may leave). A project keeps at least one owner. |
| `GET /api/projects/<id>/audit` | The project's audit events (admin; `?limit=`, `?before=`) |
| `GET` / `POST /api/projects/<id>/targets` | Internal targets, or request one (admin): `{"hostname", "networks", "ports", "reason", "days"}` |
| `POST /api/targets/<id>/revoke` | Revoke a target (project admin or platform administrator) |
| `GET /api/admin/targets`, `POST /api/admin/targets/<id>/approve` or `/reject` | Review requests (platform administrators; not your own) |
| `GET /api/admin/audit` | The full audit trail (platform administrators) |
| `GET /api/account/sessions`, `POST /api/account/sessions/<id>/revoke` | Your active sessions; end one |

`POST /api/websites` also takes `"project_id"` (default: your personal project). Members whose role doesn't allow an action get `403`; non-members get `404`. `POST /api/scan/<id>/cancel` answers `202` with `"pending": true` when another server process holds the scan; it stops at that process's next heartbeat.

---

## Project structure

```
app.py                     Flask routes only (pages, JSON API, PDF download), security headers, access log
config.py                  Validated settings (WEBCHECK_ENV, production safety rules)
logging_config.py          Structured JSON/text logging with request ids
jobs.py                    Scan jobs: fixed worker pool, bounded queue, per-session ownership, limits (thread-safe)
version.py                 Application version
pyproject.toml             Project metadata, pytest and ruff settings
requirements-runtime.txt   Runtime dependencies (production)
requirements-lock.txt      Hash-locked runtime dependencies (production install)
requirements-test-lock.txt Hash-locked runtime + test dependencies (CI)
requirements.txt           Runtime + test dependencies
requirements-dev.txt       Lint, audit and browser-test tools
.github/workflows/ci.yml   CI: lint, tests (Python 3.10–3.14, PostgreSQL 16), browser tests, dependency audit
alembic.ini, migrations/   Database migrations (Alembic): 0001 scans … 0006 notifications
webcheck/                  Quality platform (active only with WEBCHECK_DATABASE_URL)
  db.py, models.py         SQLAlchemy engine/sessions and the schema
  store.py                 Persists scans and findings (JobManager listener), fingerprints, recovery
  maintenance.py           Per-process thread: heartbeats, save retries, stale-scan recovery, scheduler
  ratelimit.py             Rate limits shared by all processes (PostgreSQL, sliding window)
  auth.py                  Accounts, sign-in, sessions, CSRF tokens, login_required
  websites.py              Website management; web_websites.py: pages and API
  scheduler.py             Daily/weekly monitoring
  scoring.py               Health Score (documented formula)
  history.py               New/resolved/recurring issues, trends
  recommendations.py       Ranked, deterministic recommendations
  notifications.py         Deduplicated alerts; web_notifications.py: pages and API
  dashboard.py             Dashboard figures; web_dashboard.py: page and API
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
templates/                 base.html, index.html, 404.html, auth/, websites/, overview.html, notifications.html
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

**Automated tests: 568 tests, all passing** (version 2.0.0a1, after the production-readiness review). Each run used a fresh copy of the project, a new virtual environment and `pip install -r requirements.txt`:

| Python | Result |
|---|---|
| 3.10.20 | 559 passed, 2 skipped (browser tests: Playwright not installed) |
| 3.11.18 | 559 passed, 2 skipped |
| 3.12.3 | 559 passed, 2 skipped |
| 3.13.18 | 559 passed, 2 skipped |
| 3.14.6 | 559 passed, 2 skipped |

These runs used PostgreSQL 16 with the database tests required. The 9 browser tests passed locally with Playwright 1.63 and Chromium, and they run in CI on every push. Version 1.0.0 was also tested on the Python 3.15 beta; 2.0.0a1 wasn't.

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

- **Detection is measured, not complete.** On OWASP Juice Shop, WebCheck finds 6 of 11 in-scope weaknesses after
  this phase's changes, and none of the 11 before them. On the blind benchmark it finds 27 of 28 after tuning, and 13
  of 28 on its first, independent scan. Stored XSS is seen only when a stored payload runs on page load.
  Object-level authorisation (IDOR) is checked with neighbouring ids only. The sign-in rate-limit probe covers
  HTML sign-in forms only. Details: `docs/QA_REPORT.md`.

- **JavaScript isn't executed by the HTTP scan.** The isolated browser checks run pages in Chromium: for local test targets in development, and for real websites only with `WEBCHECK_BROWSER_TESTING=authorized` and the website owner's approved authorisation (docs/SECURITY.md). The HTTP scan analyses the HTML the server returns, as most crawlers and link previews do. For single-page apps (React, Vue and so on) that build their links and content in the browser, only the initial HTML shell is analysed, so fewer pages, links and images are found. WebCheck **detects** this situation and explains it with an informational "JavaScript-rendered page" finding.
- Line numbers refer to the HTML as the server sent it (what Ctrl+U shows), not to template or source files in your project.
- **External links aren't checked** (by design in this version). External images are checked only when you enable the option.
- **`robots.txt` isn't read.** Crawl rules aren't consulted. The page limit, depth limit, 5-minute cap and rate limiting keep the load on a site low.
- `srcset` / `<picture>` sources, CSS background images and `<link>` assets aren't checked.
- Security headers are checked on the start page only.
- Without `WEBCHECK_DATABASE_URL`, scans live in memory: they're lost on restart and need a single process. With the database they wait in a durable queue. A scan that was **running** when its worker stopped is restarted from the beginning (up to 3 attempts), not resumed where it was.
- On a shared computer, anonymous scans made in the browser just before someone signs in move into that person's account.
- Registration says when an e-mail address is already taken. It's rate limited, and closed by default in production.
- Alerts are in-app only. E-mail or chat delivery needs an SMTP server or webhook to be chosen first.
- Scanned data is kept for the project's retention period (default 365 days).
- API testing reads JSON specifications only (no YAML yet). The component advisory list is curated and small: no finding is not proof of safety.
- In the PDF, Arabic and Hebrew text is shaped and ordered correctly within lines. Complex scripts that need other shaping engines (for example Indic scripts) may not display correctly.

---

## Live demo checklist (for presentations)

**Presentation environment (QA phase):** `demo/presentation.sh` builds a clean demonstration over HTTPS with
synthetic data only: four accounts (owner, admin, tester, viewer), the project "Northwind Market
(demonstration)", the demo shop with planted defects, its fixed build, and a copy that is scanned, fixed and
retested. It also includes reviewed findings and reports. WebCheck and every demo shop are served over HTTPS
with a per-run lab CA, on loopback only; nothing connects to a Saha system. The accounts are written to
`accounts.txt` (mode 600). See `docs/TESTING.md` §4.

**Full platform demo (database, vault, isolated browser, API, reports):** see `docs/OPERATIONS.md` §8. It runs the synthetic demo shop (`demo/demo_app.py`) and drives the whole workflow with `demo/walkthrough.py`.

**Scanner-only demo:**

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
