# Testing WebCheck

Every way WebCheck is tested, how to run each one, and what each can and cannot show.

## 1. Automated tests (pytest)

| Suite | Command | Needs |
| --- | --- | --- |
| Unit and integration | `python -m pytest -q --ignore=tests/e2e` | PostgreSQL test databases named `*_test` (see `tests/conftest.py`) |
| Browser (e2e) | `PLAYWRIGHT_BROWSERS_PATH=… python -m pytest -q tests/e2e` | Playwright 1.63.0 Chromium; root and util-linux for the isolated browser |
| Lint | `ruff check .` | |

CI runs the unit and integration suite on Python 3.10–3.14 and the browser suite on 3.13 (18 checks).
`selftest/blind/` is third-party benchmark code and is excluded from lint.

The QA phase added these test files:

- `tests/test_detection_qa.py`: the new detection checks against canned responses (a fake client), with a
  positive and a negative case each. Covered: boolean-based SQL injection, attribute-context XSS, exposed files
  behind a catch-all, substring allow-list redirects, the sign-in rate-limit probe, DOM signals, object-level
  authorisation in the browser and the API, single-page-app refusals, hash routes, `<output>` elements.
- `tests/test_qa_security.py`: fixes for the security review. SEC-01 is tested end to end and fails without the
  fix.
- `tests/test_tls_lab.py` and `tests/e2e/test_browser_tls.py`: the HTTPS lab. A certificate is refused without
  the lab CA, accepted with it, and still refused when it comes from another CA, in both the scanner and the
  isolated browser.

The child-side browser probes (search fields, neighbouring object ids, hash-route parameters) are tested in CI
only through their decision logic. They were checked end to end against OWASP Juice Shop, which does not run
in CI.

## 2. Self-test: WebCheck scans WebCheck

```
WEBCHECK_DATABASE_URL=postgresql://webcheck:…@127.0.0.1:5432/webcheck_demo_selftest \
WEBCHECK_APP_DATABASE_URL=… WEBCHECK_WORKER_DATABASE_URL=… \
WEBCHECK_JUICESHOP_URL=http://127.0.0.1:3000 \
PYTHON=python3.13 PLAYWRIGHT_BROWSERS_PATH=… selftest/run_selftest.sh ROUND OUTPUT_DIR
```

- WebCheck serves HTTPS with a throw-away lab CA made for the run. The CA is trusted through
  `WEBCHECK_EXTRA_CA_FILE` and certificate checking is never turned off. `SELFTEST_HTTP=1` runs the older
  plain-HTTP lab.
- WebCheck scans its own UI in four roles and its own API in two.
- It also scans the benchmark shop (with planted defects, and a fixed twin), the blind benchmark and, when
  `WEBCHECK_JUICESHOP_URL` is set, OWASP Juice Shop.
- The driver then runs 33 script checks that a scanner cannot make: rate limiting, CSRF, SSRF, role escalation,
  tenant isolation, input validation, secrets and sign-out.
- Scores are written to `benchmark-score.json`, `blind-score.json` and `juiceshop-score.json`.

## 3. Benchmarks and what their figures mean

| Benchmark | Written by | Use |
| --- | --- | --- |
| `demo/demo_app.py` (shop and fixed twin) | WebCheck's developer | Regression baseline only. It is not evidence of accuracy. |
| `selftest/blind/` (Harbor Rooms) | An agent that did not read WebCheck's code | Independent only for its first scan (round 4: 13/28). Every later figure is "after tuning". |
| OWASP Juice Shop 20.5.0 | OWASP | Independent only for its baseline (round js0: 0/11). Every later figure is "after tuning". See `docs/JUICE_SHOP.md` |

Running Juice Shop: `selftest/juiceshop/run_juiceshop.sh RELEASE.tgz DIR [PORT]`. It checks the release hash and
runs Juice Shop as an unprivileged user on 127.0.0.1 only.

## 4. Presentation environment

`demo/presentation.sh` builds a demonstration with synthetic data:

- WebCheck and the three demo shops over HTTPS, with one lab CA created for the run (`lab-ca.pem` is copied
  next to the reports, to trust in a browser if wanted); everything listens on 127.0.0.1 only;
- four synthetic accounts (`@northwind.example.test`) with random passwords, written to `accounts.txt` (mode
  600) and nowhere else; the shop's sign-in and the API token are random per run;
- one project, "Northwind Market (demonstration)", and a database that must be named `webcheck_demo*`;
- the shop with planted defects, its fixed build, and a copy used for the fix-and-retest step;
- scans, reviewed findings (each review note says what it is: a planned fix, or a risk accepted only for the
  demonstration) and reports.

Verified in the final verification pass: every report's target is `https://127.0.0.1:881x`; the reports contain
no password, token or `saha` address; the brand text appears only where `WEBCHECK_BRAND_SUFFIX` puts it; the
worker log has no errors. The retest moved from 8 High, 19 Medium, 16 Low to 0 High, 1 Medium, 1 Low.

Brand settings (`WEBCHECK_BRAND_SUFFIX`, `WEBCHECK_BRAND_TAGLINE`) are optional; see decision D-9 in
`SECURITY.md`.

## 5. What testing cannot show

- No benchmark is a complete list of weaknesses.
- Passing the self-test does not prove WebCheck is secure. An independent review is needed for that
  (`docs/QA_REPORT.md` §9).
- Only the development configuration has been scanned. Production settings have not been tested.
