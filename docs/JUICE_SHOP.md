# OWASP Juice Shop: the independent discovery benchmark

Approved by the product owner on 2026-12-31 (03:34 Riyadh) as the independent benchmark for WebCheck's discovery
capabilities. WebCheck was not developed against it. Its first scan, made with the scanner exactly as it was
before any change in this phase, is the independent figure; any later figure is labelled "after tuning".

## Source (recorded before the download)

| Item | Value |
|---|---|
| Project | OWASP Juice Shop, https://owasp.org/www-project-juice-shop/ |
| Official repository | https://github.com/juice-shop/juice-shop (tags read with `git ls-remote`; newest tag `v20.5.0`) |
| Package | Official prebuilt release asset `juice-shop-20.5.0_node22_linux_x64.tgz` |
| URL | https://github.com/juice-shop/juice-shop/releases/download/v20.5.0/juice-shop-20.5.0_node22_linux_x64.tgz |
| Download size | 62,719,966 bytes (59.8 MiB), from the release asset's `Content-Length` |
| Runtime | Node.js 22 (the lab has v22.23.5) |
| SHA-256 (computed after download) | `575002323d9b26d543d713f09998830ff540fe59c041acb66dad631b23f9c210` |

Docker was not used: the lab machine has no Docker daemon.

## Lab conditions

- Unpacked outside the repository in its own directory and run as an unprivileged user, bound to 127.0.0.1 only.
  It is never exposed publicly and no external target is involved.
- Its own seeded, synthetic data only. No real accounts or credentials.
- WebCheck scans it with its normal, non-destructive settings: no data-changing API calls, no load testing and
  no bypassing of anything.
- Juice Shop's code is not changed. Its challenge list (`data/static/challenges.yml`) is the source of the
  ground truth.

## How it runs in the lab

`selftest/juiceshop/run_juiceshop.sh` unpacks the release outside the repository and runs it as the unprivileged
user `jsbench`, with `selftest/juiceshop/loopback-only.js` preloaded so that every server socket binds to
127.0.0.1. Checked on the first start: it listens on 127.0.0.1:3000 only, and the machine's other address refuses
connections.

## Ground truth

`selftest/juiceshop/ground_truth.json` was written and committed before WebCheck first scanned Juice Shop. It
places each of the 118 challenges either in scope (11 weaknesses) or out of scope, with a reason. In scope means
an automated, non-destructive scanner can observe the weakness with GET requests, a signed-in browser and
read-only API calls, without solving a puzzle or chaining exploits. The developer made this selection. The
challenges are also not a complete list of Juice Shop's weaknesses, so findings outside them are classified by
hand in `manual_classification.json`.

## Results

| Round | Scanner | In scope detected | Missed | Findings judged false | Precision* |
|---|---|---|---|---|---|
| js0 | unchanged (`d556bf9`), **independent** | **0 / 11** | all 11 | 3 (failed sign-in; two "restricted page reachable") | 0.40 |
| js4 | after this phase (`b632f1f`), **after tuning** | **6 / 11** | JS03, JS05, JS09, JS10, JS11 | 0 | 1.00 |
| js6, js7 | final verification pass (js7 at `367ded9`), **after tuning** | **6 / 11** | JS03, JS05, JS09, JS10, JS11 | 0 | 1.00 |

### Final verification: each detection checked against the ground truth and the live lab (js6, unchanged in js7)

Each of the six detections was compared with its ground-truth entry and then re-checked by hand against the
running lab, using read requests plus one write to the lab: registering one new synthetic Juice Shop account
[manual]:

| Id | WebCheck's evidence | Re-checked by hand | Verdict |
|---|---|---|---|
| JS01 `/ftp` | listing page, "Directory listing exposes backup files" (High) | `/ftp` answers 200 and lists `package.json.bak`, `package-lock.json.bak`, `coupons_2013.md.bak` | True positive. **Severity differs:** the ground truth says Medium; WebCheck reports High because the listing contains backups. Recorded as a severity mismatch and left unchanged |
| JS02 `/metrics` | Prometheus text (`# HELP juiceshop_…`) | 200 with the same text | True positive, severity matches |
| JS04 DOM XSS | the search text was rendered as markup in the browser | in a fresh browser, `/#/search?q=<wcverify>harmless</wcverify>` creates a `wcverify` element; plain text does not | True positive, severity matches |
| JS06 SQL injection | `SQLITE_ERROR` after a quote in `/rest/products/search?q=` | `q=1'` gives HTTP 500 "SQLITE_ERROR: … syntax error"; `q='))--` returns the whole product list | True positive, severity matches |
| JS07 basket IDOR | own basket UserId 17, neighbour UserId 16, anonymous 401 | a new synthetic account (basket 7) reads basket 1 (UserId 1) and basket 2 (UserId 2); anonymous gets 401 | True positive, severity matches |
| JS08 open redirect | `to=https://webcheck-redirect-probe.invalid/?u=<allowed URL>` → 302 to that host | the same request gives 302 to the `.invalid` host; without the allowed URL in the query, 406 | True positive (substring allow-list), severity matches |

The five misses were re-confirmed as missed in js6 and js7. No finding was matched to a defect by changing a rule in this
pass.

The first published scores were 1/11 and 7/11. The independent review (QA-01) found that the JS03 rule (any
error-handling finding anywhere) had matched a soft-404 finding, which is not the stack-trace weakness. The rule
was tightened, its old form is kept in `rule_history`, and every round was re-scored. The JS09 rule was
tightened as well (QA-08). No rule was loosened.

\* (findings matching a defect + real weaknesses outside the list) / all judged findings; findings that are true
of the lab (plain HTTP) are left out. Every unmatched finding is labelled in `manual_classification.json`, by
WebCheck's developer and with the reason (4 to 5 of the "good" findings rest on these labels; the reviewer asks
for them to be re-checked by someone else: QA-09).

The scope rule follows WebCheck's designed reach (no POST-body injection, no data-changing requests), so the
recall means "within that reach", not coverage of Juice Shop or of the OWASP categories.

| Id | Weakness | js0 | js4 | What changed |
|---|---|---|---|---|
| JS01 | `/ftp` directory listing | missed | found (High, lists backups) | exposed-file probes no longer stop on a catch-all site; serve-index listings recognised |
| JS02 | `/metrics` exposed | missed | found | `/metrics` (Prometheus format) added to the sensitive paths |
| JS03 | unhandled error / stack trace | missed | missed | not improved: the database-error page the SQL probe provoked was reported as SQL injection (JS06); no finding reported the unhandled error itself |
| JS04 | DOM XSS in the search | missed | found (High) | hash-route crawling, SPA sign-in, search-field probe |
| JS05 | reflected XSS on order tracking | missed | missed | no order-tracking URL was reached in the signed-in crawl, so the parameter was never probed |
| JS06 | SQL injection in product search | missed | found (High) | the app's own API calls are probed; an empty value gets a sample before the quote |
| JS07 | IDOR on `/rest/basket/{id}` | missed | found (High, other owner) | neighbouring-id probe on the app's own requests |
| JS08 | open redirect (substring allow-list) | missed | found | links rendered by the SPA are probed; allow-list variant |
| JS09 | credentials hard-coded in `main.js` | missed | missed | no secret scanning of JavaScript |
| JS10 | `/support/logs` listing | missed | missed | not a well-known path; not added (that would only fit this benchmark) |
| JS11 | CSRF on `/profile` | missed | missed | `/profile` is only linked from a menu that renders when clicked |

Changes made after the baseline, and whether they are general: hash routes, SPA sign-in, session storage across
tabs, router links, search fields, neighbouring ids and probes on the app's own requests apply to any
single-page app. The in-page refusal wording came from Juice Shop's own text, so such refusals are now reported
(Info) for a person to confirm, never counted silently. The serve-index title and `/metrics` were added after seeing Juice
Shop; both are common in real deployments, but the JS01/JS02 gains are partly fitted. That is why only js0 is
called independent.

The challenge list is not a complete list of Juice Shop's weaknesses, and 107 of its 118 challenges are out of
scope for a non-destructive scanner (reasons in `ground_truth.json`). These figures do not claim complete
coverage.
