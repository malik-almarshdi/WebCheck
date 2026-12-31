# User manual

For people who scan websites and work with the results. Administrators: see `docs/ADMIN_GUIDE.md`.

## Signing in

* Sign in with your e-mail address and password, or with *Single sign-on* if your organisation set it up.
* If two-step sign-in is on, enter the 6-digit code from your authenticator app (or one recovery code).
* *Forgot your password?* sends a reset link if e-mail is set up; otherwise ask an administrator for one.
* Your e-mail address in the menu bar opens *Account security*: turn two-step sign-in on or off, change your
  password. Changing your password signs out your other sessions.

## Joining a project

You get an invitation link from a project owner (by e-mail or from them directly). Open it and sign in with
the invited address, or create your account there if you have none. The link works once, for 7 days, and
only for the invited address.

## Websites and scans

1. *Websites → Add a website*: the address and the project. Only public sites on standard ports.
2. *Scan now* (testers and above). Progress is shown live; a scan can be cancelled.
3. Optional, set by project admins in the website's *Test profile*: the isolated browser, a stored test
   login, an API specification (OpenAPI 3 / Swagger 2 JSON), restricted paths that must refuse access, and
   the safe security probes. WebCheck never sends data-changing API requests unless that was explicitly
   allowed for the website.
4. *Monitoring* runs scans daily or weekly and notifies you of new problems.

Browser checks of a real website run only when the site's owner has authorised them: a project owner records
the authorisation on the project page and a platform administrator approves it. Without one, the report shows the
browser checks as skipped and says why. Checks that type into the site's forms run only if the owner authorised
them separately.

## Results

* **Health score** (0–100, formula version 3): a weighted summary; one High finding caps it at 74 and a
  Critical at 49. Categories with nothing to measure are shown as *not measured*.
* **Checks**: *Passed*, *Failed*, *Warning*, or *Not tested* — a check that had nothing to test (no pages,
  no parameters, a probe that got no answer) is never shown as passed.
* **Findings**: what, where (page, line, snippet), why it matters, how to fix it, and evidence.
* **Review**: mark a finding *confirmed*, *false positive*, *accepted risk* or *fixed (awaiting retest)*; the
  next scan shows whether it is gone.
* **Changes**: new, resolved and recurring findings compared with the previous scan.
* **Evidence**: screenshots, page HTML and API logs. Evidence from scans that signed in with a test login is
  available to testers and above only. Every download is recorded in the audit trail.
* **Reports**: the HTML report and the PDF. Each view or download is recorded.

## What WebCheck does not do

WebCheck runs safe, non-destructive checks. It does not find every vulnerability, it does not test with
data-changing requests unless allowed, and its detection rates are measured on limited benchmarks
(`docs/QA_REPORT.md`). Treat a clean report as "nothing found by these checks", not as proof of security.
