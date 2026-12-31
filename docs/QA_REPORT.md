# WebCheck – Self-Testing & Quality Assurance Report

Branch `feature/qa-hardening`, built on `feature/self-testing` (`74d63e9`, PR #9). Final round **js7**, run from commit
`367ded9` in the final verification pass (§16), with the "never Passed when nothing was tested" rule in place;
the exact commits and test counts are in §16. Dated 2026-12-31. All testing ran on one isolated machine, on loopback addresses, with synthetic
data only. Nothing was deployed, no Saha system was contacted, and nothing was merged.

Sources are marked throughout: **[WebCheck]** a finding from a WebCheck scan; **[manual]** reading code, results
or pages by hand; **[tests]** pytest; **[review]** an independent reviewer; **[human]** needs a person to
confirm.

## 1. Executive summary

- **WebCheck tested on itself:** in the final round, WebCheck's scans of its own interface (four roles) and its
  own API (two roles) report **no findings above Info** in the HTTPS lab [WebCheck]. In the last HTTP round
  before this phase they reported "not served over HTTPS" and "password field over HTTP". Those disappeared
  because the lab now serves HTTPS, not because the checks were relaxed. All 33 script checks pass [tests].
- **Independent detection, before any change:**
  - OWASP Juice Shop baseline: **0 of 11** in-scope weaknesses, with 3 false positives (precision 0.40).
  - Blind benchmark, first scan in an earlier phase: **13 of 28**.
- **After this phase's changes ("after tuning", not independent):**
  - Juice Shop: **6 of 11**, with no false positive among 11 judged findings.
  - Blind benchmark: **27 of 28**, with 0 of 12 hard negatives flagged.
  - Shop regression baseline: 22 of 22, and 0 false positives on its fixed twin.
- **Security of WebCheck itself:** an independent review found one High issue (SEC-01): any project admin could
  have a stored credential sent to a host they control. It is fixed and tested end to end. Five Low/Info items
  remain open, each with a decision or plan.
- **Methodology review:** a second independent review checked the code, the method and the figures. It
  corrected the Juice Shop scores downward (QA-01) and found three probe defects (QA-02/03/04). All High and
  Medium items were fixed.

## 2. Product overview

WebCheck is a website quality and security testing platform:

- a Flask web app and separate scan workers, over PostgreSQL with row-level security;
- an encrypted credential vault;
- an isolated Chromium browser behind an egress proxy;
- engines for HTTP crawling, safe security probes, signed-in browser checks, API contract and authorisation
  tests, and front-end assets;
- HTML and PDF reports with evidence, recommendations and retest comparison.

For the demonstration it can be shown as "WebCheck by Saha – Enterprise Website Quality & Security Testing
Platform". That wording is a setting that is off by default (`WEBCHECK_BRAND_SUFFIX`, `WEBCHECK_BRAND_TAGLINE`),
and its use needs Saha's approval (decision D-9).

## 3. Testing methodology

1. Inventory of every earlier finding and review note, classified into WebCheck defects, environment issues,
   detection gaps, false alarms and report/UX issues (§10).
2. Fixes, each with a regression test (§11).
3. Detection gaps studied one by one: why each was missed, where the cause lay, the fix, and its limits (§7).
4. Benchmarks:
   - the developer's own shop (a regression baseline only);
   - the blind benchmark (independent only for its first scan);
   - OWASP Juice Shop. Its ground truth was committed before the first scan, and its baseline was scanned with
     the scanner unchanged.
5. Rounds js0–js5 of the self-test, re-run after fixes.
6. Two independent reviews by separate agents that did not write the code: security (SEC-01..12), then code,
   method and results (QA-01..12).

## 4. Test environment

| Component | Detail |
|---|---|
| WebCheck | Web app over HTTPS on 127.0.0.1:5000, using a throw-away lab CA created per run and trusted only through `WEBCHECK_EXTRA_CA_FILE` (certificate checking never off), with Secure cookies; one scan worker; PostgreSQL 16 database `webcheck_demo_selftest` |
| Accounts | Synthetic: owner, admin, tester, viewer, plus an outsider in another tenant |
| Benchmarks | Shop with planted defects (:8801) and its fixed twin (:8802); blind benchmark (:8803); OWASP Juice Shop 20.5.0 (:3000, official release, SHA-256 recorded, unprivileged user, loopback only) |
| Python | 3.10, 3.11, 3.12, 3.13 (with the browser tests), 3.14 |

## 5. Self-testing results

| Round | WebCheck findings on itself (above Info) | Script checks |
|---|---|---|
| 7 (previous phase, HTTP lab) | Environmental only: HTTPS (Medium) and password over HTTP (High) | 33/33 |
| js1 (first HTTPS round) | "TLS certificate expires soon" ×4: the lab certificate was valid for 2 days, now 90 [WebCheck] | 33/33 |
| js2–js7 | **None** (6 scans per round) [WebCheck] | 33/33 |

The clean result shows that WebCheck's pages, headers, cookies, forms, CSRF protection, role boundaries and API
contract raise nothing in WebCheck's own checks: about 4 HTTP pages and 17–18 browser pages per role. It does
**not** show anything about production configuration, POST-body injection, depth beyond these pages, or attacks
WebCheck does not test. WebCheck was also tuned against its own app in earlier rounds [review].

Each script check is listed in `summary.json`:

- sign-in rate limiting (429 after 10);
- cross-origin writes refused;
- SSRF refusals (metadata, private, IPv6, file);
- role escalation refused;
- tenant isolation (404 as owner, admin and outsider);
- input validation (400);
- no hashes or tokens in API answers;
- sign-out revokes the session.

## 6. Blind benchmark results

Harbor Rooms: 28 planted defects and 12 hard negatives, written by an agent that did not read WebCheck's code.

| Round | Detected | Hard negatives flagged | Status |
|---|---|---|---|
| 4 (earlier phase) | 13 / 28 | 0 / 12 | **Independent** |
| 7 (end of the previous phase) | 22 / 28 | 0 / 12 | After tuning |
| js5 | **27 / 28** automatic; D27 also by hand | 0 / 12 | After tuning |
| js6, js7 (final verification) | **27 / 28** automatic | 0 / 12 | After tuning |

- By class in js5: every class complete except CORS (0/1).
- D27 was reported on `/api/bookings`, which its description names; the scorer matches only `/api/me`.
- **Harness knowledge** [review QA-06]:
  - D10 (IDOR) is found only because the driver gives the scan one of the account's own booking ids, as a
    tester would;
  - the rate-limit probe was enabled for this site only;
  - the scorer maps check ids added later;
  - the dialog signal was written after reading D04.

## 7. Detection accuracy

### Juice Shop (in-scope weaknesses: 11 of 118 challenges, selected by the developer before scanning)

| Round | Detected | Missed | False positives | Precision |
|---|---|---|---|---|
| js0 (**independent**, scanner unchanged) | **0 / 11** | all | 3 | 0.40 |
| js5 (after tuning) | **6 / 11** | JS03, JS05, JS09, JS10, JS11 | 0 | 1.00 |
| js6, js7 (final verification) | **6 / 11**, each re-checked by hand against the live lab (§16) | same five | 0 | 1.00 |

- Detected in js5:
  - `/ftp` listing with backups (High);
  - `/metrics` (Medium);
  - DOM XSS in the search (High);
  - SQL injection in product search (High);
  - basket IDOR, another owner's basket (High);
  - open redirect through a substring allow-list (Medium).
- The scope follows WebCheck's design (no POST-body injection, no data-changing requests). Recall means "within
  that reach", not coverage of Juice Shop or of OWASP categories.
- The first published scores (1/11 and 7/11) were corrected after review QA-01.

### The categories that were missed before

| Category | Why it was missed | Where | What changed | What can be claimed |
|---|---|---|---|---|
| XSS in attribute values | `<` `>` encoded, quotes not; WebCheck looked only for a raw tag | Response analysis | A second marker tries to add an attribute; the page is parsed for it (HTTP and browser) | Found on blind D02 and in tests; reflected only |
| Boolean blind SQLi | Only error messages were looked for | Test generation | True/false AND pairs, twice, on stable pages only; never OR | Found on blind D07; stable pages only; LIKE contexts can hide it |
| Stored XSS | WebCheck sends no data-changing requests and saw no execution signal | Test generation (by design) | A JavaScript dialog opened by a page on plain load is reported (Medium, to verify) | **Partial:** only payloads that run on load and open a dialog. No write-then-read probe |
| IDOR | No object probing | Test generation | Neighbouring ids for the app's own numeric-id calls (browser) and API path ids, with an anonymous retry and owner comparison | Found on Juice Shop basket and blind D10 (with an operator-supplied id). High only for accounts marked standard |
| Sign-in rate limiting | Not tested (only by the script, for WebCheck) | Test generation | Opt-in probe: up to 15 failed sign-ins with a made-up user | **HTML sign-in forms only**; JSON or SPA sign-in not tested; the "limited" outcome has met no real limiter outside unit tests |
| Vulnerabilities behind sign-in | Single-page apps defeated the sign-in and the crawl | Crawling | SPA sign-in, hash routes, router links, session storage, search fields, probes on the app's own requests | Juice Shop's signed-in pages reached; HTTP re-probes of signed-in URLs are sent without credentials |

## 8. False positives and false negatives

**False positives fixed**, found by WebCheck runs and confirmed by hand [WebCheck, manual]:

- "Sign-in failed" on a single-page app: the selector union picked the search box and the menu button.
- "Restricted page reachable" on hash routes.
- Console errors caused by session storage being lost between tabs.
- `<output>` elements counted as unlabelled fields.
- Exposed-file probes skipped entirely on catch-all sites, a false negative that is now judged.

Juice Shop findings outside the in-scope list were all labelled by the developer with reasons, and need human
re-checking [human, review QA-09]:

- missing CSP;
- JWT cookie readable by scripts;
- unlabelled rating slider and file input;
- soft 404.

**Remaining false negatives:**

- Juice Shop JS03, JS05, JS09, JS10 and JS11 (reasons in `docs/JUICE_SHOP.md`);
- blind D27;
- the shop's API IDOR (out of scope there).

## 9. Security findings (WebCheck itself)

Independent security review of `d556bf9` [review]:

- **SEC-01 (High):** credentials not bound to an origin. **Fixed.**
- SEC-02, SEC-07, SEC-08, SEC-09 and SEC-11: **fixed**.
- SEC-06: **partly fixed**.
- SEC-03, SEC-04, SEC-05, SEC-10 and SEC-12: **open**, with decisions D-8 and D-11 or plans.

The reviewer judged these sound:

- sessions, CSRF, RBAC and RLS;
- SSRF and DNS rebinding;
- the egress proxy;
- browser isolation;
- the vault;
- log and evidence scrubbing.

The full table is in `docs/SECURITY.md`. Areas covered:

- authentication and sessions;
- authorisation and tenant isolation;
- CSRF, SSRF and input validation;
- rate limiting;
- API security and credential handling;
- the audit trail;
- browser isolation and egress;
- uploads (none exist) and secrets exposure;
- error handling and dependencies.

Screenshots and reports are checked for secrets: signed-in screenshots black out the user name, and are withheld
if a secret is visible [tests]. The QA-phase e2e test asserts that the replayed authorisation header is never
recorded [tests].

## 10. Fixes implemented

| Group | Items |
|---|---|
| WebCheck security | SEC-01 origin binding (sealed with the secret; worker refusal; cleared when a website moves); SEC-02 no credential over HTTP except loopback in development; SEC-07/08 lab TLS settings refused in production; SEC-09 no PDF copies on disk; SEC-11 narrower `/etc/ssl`; SEC-06 Playwright pinned |
| Environment | HTTPS lab: an extra trusted CA for the scanner and the isolated browser (per-run NSS database), TLS for the development server, 90-day lab certificates |
| Detection | §7 table, plus the API example fallback (a shared example id that gives 404) |
| Accuracy and UX | Health score v2: capped at 74 with one High finding, 5 lower for each further one (never below 50), and at 49 for a Critical (a site with nine Highs had scored 92, "Excellent"); in-page refusals reported, not hidden; IDOR severity tied to the account type |
| Review QA-01..12 | Rules tightened and every round re-scored; search probe limited to real search fields with writes blocked; anonymous IDOR request from a fresh context; negative tests; wording |

## 11. Regression test evidence

New tests:

- `tests/test_detection_qa.py`: 25 cases, each with a positive and a negative where relevant.
- `tests/test_qa_security.py`: includes the end-to-end SEC-01 scenario, which fails without the fix.
- `tests/test_tls_lab.py` and `tests/e2e/test_browser_tls.py`.
- `tests/e2e/test_child_probes.py`: covers chat boxes, blocked writes, the anonymous IDOR check and header
  redaction.

Mutation checks: the reviewer's 13, plus 4 more. Each protected test fails when its fix is removed.

Full suites at `9ad69aa`: Python 3.10, 3.11, 3.12 and 3.14 each 1117 passed, 14 skipped; Python 3.13 with
the browser tests 1149 passed, 14 skipped; 0 failures. CI on PR #10: 18 of 18 checks passed. ruff clean.
Final figures, after the final verification pass, are in §16.

## 12. Remaining limitations

- **Juice Shop** JS03, JS05, JS09, JS10 and JS11 are not detected:
  - no secret scanning of JavaScript;
  - no menu-only links;
  - no order-tracking URL was reached;
  - no unhandled-error detection beyond the database error.
- **Stored XSS:** no write-then-read probe; only payloads that execute on load.
- **IDOR:** needs an own object id (from the app's traffic or the operator); no second-account confirmation.
- **Rate limiting:** HTML form sign-in only.
- **Boolean SQLi:** stable pages only, GET only.
- **Signed-in URLs** re-probed by HTTP are sent without credentials.
- **Child-side probes** are tested in CI with a small fixture, and end to end only against Juice Shop.
- **Production configuration** has not been scanned (SR-14).
- **Juice Shop labels** were self-assigned by the developer.

## 13. Risk assessment

| Risk | Likelihood | Impact | Status |
|---|---|---|---|
| Overstating detection | Medium | High (wrong decisions) | Every figure is labelled independent or after tuning; reviewer corrections applied |
| Probes changing data on a target | Low | Medium | GET only; writes blocked during the search probe; rate-limit probe opt-in (QP-1..5) |
| Credential misuse by a project admin | Low after the fix | High | SEC-01 fixed; audit of credential opens still missing (SEC-10) |
| Viewer sees signed-in evidence | Medium | Low–Medium | Decision D-11 |
| Account lock-out abuse | Medium | Low | Accepted (SEC-05); lasting fix with SSO (D-1) |
| Brand implies endorsement | — | Reputational | Off by default; decision D-9 |
| Unpinned browser build | Low | Medium | Playwright pinned; hash-locked worker requirements pending |

## 14. Recommendations and roadmap

1. Decide D-9 (Saha name), D-11 (viewer evidence), D-1 (SSO), D-8 (e-mail for invitations and verification),
   D-10 (company CA).
2. A second-account IDOR confirmation; credentialed HTTP re-probes of signed-in URLs.
3. An opt-in write-then-read stored-XSS probe for disposable environments only.
4. A JSON/SPA sign-in rate-limit probe; secret scanning of JavaScript.
5. An audit event for credential opens and evidence downloads (SEC-10); a hash-locked worker requirements file
   (SEC-06).
6. Independent re-labelling of the Juice Shop findings; a new blind benchmark written by a person.
7. A scan of the production configuration before any deployment.

## 15. Final conclusion

The phase turned the self-test into concrete product fixes:

- a High security issue in WebCheck's credential handling is closed;
- WebCheck now tests itself in an HTTPS lab with no findings;
- it reaches single-page apps it could not reach before;
- it detects five weakness classes it missed (attribute XSS, boolean SQLi, IDOR, rate limiting, signed-in SPA
  flaws), within clearly stated limits.

Measured independently, WebCheck started from 0 of 11 on Juice Shop. After tuning it finds 6 of 11 with no
false positives judged. These figures describe a limited, developer-selected benchmark scope, not complete
vulnerability coverage.

## 16. Final verification pass

Requested before merge approval: every Passed result must stand for a test that actually ran.

**Zero-execution checks.** Each check now records how many items it tested (`tested`: pages, requests that got
an answer, parameters judged, cookies, components, operations). A check with `tested = 0` and no finding is
reported as skipped, with a summary "Not tested — <the check's own reason>", and is left out of the pass/fail
counts. A check with findings keeps its status whatever the count. Probes count only requests that got an
answer, so a probe phase in which nothing answered (a WAF reset, a refused egress) is "Not tested", not Passed.
HSTS over plain HTTP and an unreadable certificate are no longer Passed either [tests: `tests/test_not_tested.py`,
each rule mutation-checked].

The first version of this rule (`f774eb9`) still counted attempts for five HTTP probes and the API probes, and
still passed HSTS over HTTP and an unread certificate. The independent review found this (FR-01, FR-02), and an
earlier draft of this section wrongly said every remaining Passed had been checked. Both were fixed in
`367ded9`.

**All checks reviewed (js7, 13 scans, 47 distinct check ids, plus 33 script checks).** 412 check results: 273
passed, 59 failed, 21 warnings, 59 skipped or not tested; no Passed result has a count of zero. In js5, 48 of
the 328 passed results had tested nothing, and 7 more passed HSTS over HTTP: all 55 are now "Not tested" or
"Not applicable". Passed results without a count come from check types that judge a response that did arrive,
and are skipped when the site is unavailable: availability, response time, HTTPS in use, the CSP,
X-Content-Type-Options, X-Frame-Options and (over HTTPS) HSTS header checks, information disclosure (headers and
page), the API specification load, and sign-in (which fails when the sign-in fails) [manual, reading `scanner/`
and the js7 results]. Not tested in js7:

| Check | Sites | Why nothing was tested |
|---|---|---|
| Page title, meta description, alt text, server-rendered content, broken links and images | the API sites | an API has no HTML pages (Juice Shop: no `<img>` or crawlable links in its HTML shell) |
| Cookie attributes | Juice Shop, shop and twin | no cookie is set before sign-in (signed-in cookies are checked by "Session cookie security") |
| SQL injection (error, boolean), open redirect | Juice Shop, WebCheck owner scan | no query parameter on the HTTP-crawled pages (Juice Shop's are reached by the browser probes instead) |
| Signed-in SQL injection, CSRF indicators | Juice Shop | no parameter or POST form seen by the browser |
| Known-vulnerable components, licences | Juice Shop, shop twin | no component could be identified |
| HSTS (shown "Not applicable over HTTP") | the plain-HTTP benchmark sites | HSTS has no meaning without HTTPS; "HTTPS in use" reports the missing HTTPS |

**API report.** Every documented operation is now listed as tested (with its HTTP status) or not executed (with
the reason: data-changing and not authorised, unsafe path, would leave the origin, over the operation limit,
scan stopped, or attempted with no response), in the HTML report, the PDF and the API log. Tested operations are
listed first; when a specification has more than 200 operations the report says how many are not listed. The `api_contract` summary reads, for example, "5 of 6
documented operation(s) called; 1 data-changing operation(s) not run (not authorised)" (`POST /items` on the
shop API).

**Juice Shop findings re-checked by hand against the live lab** (read requests, plus registering one new
synthetic account in the lab; details in `docs/JUICE_SHOP.md`): JS01 `/ftp` (lists three `.bak` files), JS02 `/metrics`, JS04 DOM
XSS (a harmless custom element is created from the search URL), JS06 SQL injection (`q=1'` gives
`SQLITE_ERROR`, `q='))--` returns every product), JS07 basket IDOR (a new account reads users 1 and 2's
baskets; anonymous 401), JS08 open redirect (substring allow-list). All six are true positives. **One severity
mismatch:** JS01 is reported High, the ground truth says Medium (the listing contains backups); recorded,
not changed. The five misses remain missed.

**Demonstration environment.** WebCheck and all three demo shops now run over HTTPS with a per-run lab CA, on
127.0.0.1 only (the shops were plain HTTP before this pass). Accounts are synthetic (`@northwind.example.test`,
random passwords, file mode 600); the shop sign-in and API token are random per run; the database must be named
`webcheck_demo*`. A demo review note that claimed "production is HTTPS-only" (there is no production) was
replaced by an honest note. The reports contain no password, token or Saha address, and no Saha system is
contacted. The brand text is only the optional setting (decision D-9). `demo/presentation.py` now checks the
database name itself as well (FR-07).

**Score.** The health score is now version 3: a category whose checks all had nothing to test (an API site has
no images) is "not measured: nothing to measure" instead of 100. History does not compare scores of different
versions, so the change cannot show up as a score change the site did not cause (FR-04).

**Documentation corrections.** Decisions D-2, D-4 and D-6 described defaults from an early phase (no browser
automation, nothing purged, no artifact storage); they now describe the current code. The other decisions, the
SEC-01..12 table and the QP-1..5 probe risks were re-read against the code and are accurate.

**Tests and CI.** Full suites at `367ded9`, the last code commit: Python 3.10, 3.11, 3.12 and 3.14 each 1133
passed, 14 skipped; Python 3.13 with the browser tests 1165 passed, 14 skipped; 0 failures; ruff clean. The
commit after it changes documentation only. CI is reported for the exact head of PR #10 in the merge-readiness
summary, not here, because this file is part of that head.

**Independent review of PR #9 and PR #10 (final).** PR #9: ready to merge, no finding. PR #10: ready after
fixes FR-01 to FR-04, with FR-05 to FR-08 recommended. All of FR-01 to FR-08 were fixed in `367ded9`. FR-09
(Info, older than these PRs: `api_spec` stayed "passed" with its own Low "no operations" finding; operations
under paths beyond the first 500 disappeared from the counts and the report) was fixed afterwards: the check's
status now follows its findings, and unread operations are counted and listed as "not read" (§16, FR-09). The reviewer could not run the database and
browser tests or see the demo output; those were run here (above, and the demo re-run from `367ded9`).

**FR-09 (fixed after the review).** Two reporting defects in `scanner/api_tests.py`, present since `e3cc0ab`,
before PR #9:

1. `api_spec` was created as "passed" and its status was never recomputed, so an empty specification showed a
   Passed check carrying a Low finding. It is now a warning.
2. `operations()` reads the first 500 paths only (a bound on work per scan, kept). Operations under the remaining
   paths were not counted, so "N of M documented operations" understated M and the operations list did not
   mention them. They are now counted in the summary and listed as not executed ("not read").

No request, probe or limit changed: only the status and what the report says. Regression tests:
`tests/test_not_tested.py` (both mutation-checked).

The independent confirmation of this fix accepted it and found that it added one problem (N-1, Low): every
unread operation got its own entry, so a huge specification could make the API log larger than the 10 MiB
evidence limit and the scan would lose that evidence. Unread operations are now listed up to 3,500 (the old
bound, 500 paths × 7 methods) and the rest only counted; a 266,000-operation specification gives a 0.9 MB log.
The report's note for unlisted operations was reworded (N-2). Both have tests; the cap is mutation-checked.

**Final test run.** Full suites at `da914e2`, the last code and test commit: Python 3.10, 3.11, 3.12 and 3.14
each 1136 passed, 14 skipped; Python 3.13 with the browser tests 1168 passed, 14 skipped; 0 failures; ruff clean.
One earlier run at `8b7bc16` had one browser-isolation failure. Its cause was test interference, not
flakiness: five suites ran in parallel in one directory, and since FR-08 every app start deletes leftover PDFs
in `reports/`, including the `.pdf` that this test plants there. The test now plants an `.html` file; its
isolation assertion is unchanged.

**Left open (Info, from the confirmation review).** The API log's `operations_not_listed` (unread operations past
3,500) and the report field of the same name (everything not shown past 200) mean different things; and the
engine's "not listed" formula has no engine-level test (it was checked by the reviewer's script).
