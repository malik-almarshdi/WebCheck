"""Availability check for the start URL.

Classifies the site into one clear state instead of "up/down":

=====================  =====================================================
state                  meaning
=====================  =====================================================
available              the start page loaded (possibly after retries)
waking_up              hosting cold start still in progress after the wait
temporary_error        502/503/504 (temporary by nature) still failing after the retries
persistent_error       500/501/other 5xx, or the platform reports the app failed to start
suspended              hosting platform says the service is suspended/absent
access_restricted      401/403 – the page needs login or is forbidden
bot_protection         a bot-protection service blocked the request
rate_limited           429 Too Many Requests
not_found              404/410 or another 4xx on the start page
dns_failure            the domain does not resolve
connection_failure     refused / unreachable / connection dropped
timeout                no answer in time
tls_error              certificate or TLS handshake problem
blocked                redirected to a destination WebCheck may not contact
redirect_loop          too many redirects
=====================  =====================================================

Retry policy (strict, bounded):

* Hosting cold start (Render ``hibernate*``): poll for up to
  ``WAKE_WAIT_SECONDS`` with growing pauses (3 s → 10 s), each poll using a
  longer read timeout so the platform can hold the request while the app boots.
* Other 502/503/504: up to 3 attempts, 1.5 s then 3 s apart (Retry-After is
  honoured up to 5 s).
* Dropped connection or timeout: one more attempt after 2 s.
* Persistent conditions (suspended, bot protection, 4xx, DNS, TLS): no retry.
"""
from __future__ import annotations

import os
import time
from urllib.parse import urlsplit

from . import response_analysis as ra
from .findings import CRITICAL, HIGH, INFO, LOW, MEDIUM, CheckResult, Finding, status_from_findings
from .http_client import FetchResult, SafeHttpClient, _sleep_unless_stopped

SLOW_MS = 3000
VERY_SLOW_MS = 8000
def _wake_wait_from_env(default: int = 90) -> float:
    """WEBCHECK_WAKE_WAIT_SECONDS: how long to wait for a sleeping site (0–240 s)."""
    try:
        return float(max(0, min(240, int(os.environ.get("WEBCHECK_WAKE_WAIT_SECONDS", default)))))
    except ValueError:
        return float(default)


WAKE_WAIT_SECONDS = _wake_wait_from_env()
WAKE_POLL_PAUSES = (3, 5, 8, 10)          # then 10 s repeatedly
WAKE_READ_TIMEOUT = (5, 45)
GENERIC_5XX_ATTEMPTS = 3
GENERIC_5XX_PAUSES = (1.5, 3.0)

STATE_LABELS = {
    "available": "Website available",
    "waking_up": "Temporarily unavailable – still waking up",
    "temporary_error": "Temporary server error",
    "persistent_error": "Persistent server error",
    "suspended": "Service suspended / not deployed",
    "access_restricted": "Access restricted",
    "bot_protection": "Blocked by bot protection",
    "rate_limited": "Rate limited",
    "not_found": "Start page not found / client error",
    "dns_failure": "DNS resolution failure",
    "connection_failure": "Connection failure",
    "timeout": "No response (timeout)",
    "tls_error": "TLS/SSL error",
    "blocked": "Blocked destination",
    "redirect_loop": "Redirect loop",
}


def _attempt_entry(n: int, res: FetchResult, started: float) -> dict:
    entry = res.attempt_summary()
    entry["attempt"] = n
    entry["at_s"] = round(time.monotonic() - started, 1)
    return entry


def fetch_start_page(client: SafeHttpClient, url: str, progress=None, stop=None) -> tuple[FetchResult, list, float, dict | None]:
    """Fetch the start page with the bounded retry policy above.

    Returns (final result, attempt log, seconds spent waiting for a cold start,
    the hosting signal that triggered the wait – kept even after the site woke up).
    """
    started = time.monotonic()
    attempts: list = []
    wake_started: float | None = None
    wake_signal: dict | None = None
    wake_polls = 0
    generic_tries = 0
    drop_retry_used = False

    def report(msg):
        if progress:
            progress(msg)

    res = client.fetch(url, method="GET")
    attempts.append(_attempt_entry(1, res, started))
    while True:
        if stop is not None and stop.is_set():
            break
        sig = res.signal
        if res.error is None and sig and sig["kind"] in (ra.RENDER_WAKING, ra.RENDER_WAKE_ERROR):
            if wake_started is None:
                wake_started = time.monotonic()
                wake_signal = sig
            waited = time.monotonic() - wake_started
            if waited >= WAKE_WAIT_SECONDS:
                break
            pause = WAKE_POLL_PAUSES[min(wake_polls, len(WAKE_POLL_PAUSES) - 1)]
            pause = min(pause, max(0.0, WAKE_WAIT_SECONDS - waited))
            wake_polls += 1
            report(f"{sig['provider']}: the website is waking up from sleep (hosting cold start). "
                   f"Waiting {pause:.0f}s, then checking again – {int(waited)}s of max {WAKE_WAIT_SECONDS}s.")
            if _sleep_unless_stopped(pause, stop):
                break
            # While the platform is starting the app, ask for the page as a plain
            # HTTP client with a longer read timeout, so the platform can hold the
            # request until the app answers instead of serving its loading page.
            res = client.fetch(url, method="GET", timeout=WAKE_READ_TIMEOUT, extra_headers={"Accept": "*/*"})
            attempts.append(_attempt_entry(len(attempts) + 1, res, started))
            continue
        if res.error is None and sig is None and res.status_code in ra.TRANSIENT_STATUSES:
            generic_tries += 1
            if generic_tries >= GENERIC_5XX_ATTEMPTS:
                break
            pause = ra.parse_retry_after(res.headers.get("Retry-After"), 5.0)
            if pause is None:
                pause = GENERIC_5XX_PAUSES[min(generic_tries - 1, len(GENERIC_5XX_PAUSES) - 1)]
            report(f"The server answered HTTP {res.status_code} (temporary error?). "
                   f"Retrying in {pause:.1f}s (attempt {generic_tries + 1} of {GENERIC_5XX_ATTEMPTS}).")
            if _sleep_unless_stopped(pause, stop):
                break
            res = client.fetch(url, method="GET")
            attempts.append(_attempt_entry(len(attempts) + 1, res, started))
            continue
        if res.error_kind in ("timeout", "connection") and not drop_retry_used:
            drop_retry_used = True
            report(f"{res.error} Trying once more in 2s.")
            if _sleep_unless_stopped(2.0, stop):
                break
            res = client.fetch(url, method="GET")
            attempts.append(_attempt_entry(len(attempts) + 1, res, started))
            continue
        break

    wake_seconds = round(time.monotonic() - wake_started, 1) if wake_started is not None else 0.0
    return res, attempts, wake_seconds, wake_signal


def classify_state(res: FetchResult) -> str:
    if res.error is not None:
        return {
            "dns": "dns_failure", "connection": "connection_failure", "timeout": "timeout",
            "ssl": "tls_error", "blocked": "blocked", "too_many_redirects": "redirect_loop",
        }.get(res.error_kind, "connection_failure")
    code = res.status_code or 0
    sig = res.signal
    if sig:
        if sig["kind"] == ra.BOT_CHALLENGE:
            return "bot_protection"
        if sig["kind"] in (ra.RENDER_SUSPENDED, ra.RENDER_NO_DEPLOY):
            return "suspended"
        if sig["kind"] == ra.RENDER_WAKING:
            return "waking_up"
        if sig["kind"] == ra.RENDER_WAKE_ERROR:
            return "persistent_error"
    if code < 400:
        return "available"
    if code in ra.TRANSIENT_STATUSES:
        return "temporary_error"
    if code >= 500:
        return "persistent_error"
    if code in (401, 403):
        return "access_restricted"
    if code == 429:
        return "rate_limited"
    return "not_found"


def check_availability(client: SafeHttpClient, url: str, progress=None, stop=None) -> tuple[FetchResult, list[CheckResult], dict]:
    res, attempts, wake_seconds, wake_signal = fetch_start_page(client, url, progress=progress, stop=stop)
    state = classify_state(res)
    checks: list[CheckResult] = []
    avail = CheckResult("availability", "Website availability", "Availability")
    target = res.final_url or url
    sig = res.signal or wake_signal
    n = len(attempts)
    tried = f" (after {n} attempts over {attempts[-1]['at_s']:.0f}s)" if n > 1 else ""
    ev = sig["evidence"] if sig else (f"HTTP {res.status_code}" if res.status_code else res.error_kind)

    def add(issue, severity, desc, fix, evidence=ev):
        avail.findings.append(Finding("availability", issue, "Availability", severity, target, desc, fix,
                                      evidence=evidence, locations=[{"page": target, "where": "HTTP response"}]))

    if state == "dns_failure":
        add("DNS resolution failure", CRITICAL, f"{res.error} The domain {urlsplit(url).hostname} has no usable DNS records.",
            "Check the spelling of the domain. If it is yours, make sure it is registered, not expired, and that its "
            "DNS A/AAAA (or CNAME) records point to your hosting provider.")
    elif state == "connection_failure":
        add("Connection failure", CRITICAL, f"{res.error}{tried}",
            "Check that the web server is running and listening on the expected port, and that no firewall blocks it.")
    elif state == "timeout":
        add("Website did not respond (timeout)", CRITICAL, f"{res.error}{tried}",
            "Check server load and hosting status; make sure the application responds within a few seconds.")
    elif state == "tls_error":
        add("TLS/SSL certificate problem", HIGH, res.error,
            "Install a valid certificate for this exact host name (for example from Let's Encrypt), include the "
            "full certificate chain, and renew it before it expires.")
    elif state == "blocked":
        add("Redirect to blocked destination", HIGH, f"The website could not be loaded: {res.error}",
            "The site redirected to an address WebCheck is not allowed to contact (for example a private network). "
            "Check your redirect rules if this is unexpected.")
    elif state == "redirect_loop":
        add("Too many redirects", HIGH, res.error,
            "Fix the redirect rules so the URL reaches a page in one or two steps (look for http↔https or "
            "www↔non-www rules that send visitors back and forth).")
    elif state == "suspended":
        add(sig["label"], CRITICAL, sig["detail"],
            "Log in to the hosting dashboard and resume or redeploy the service (or check billing / free-tier limits).")
    elif state == "waking_up":
        add("Website still waking up (hosting cold start)", HIGH,
            f"{sig['detail']} It was still starting after WebCheck waited {wake_seconds:.0f}s{tried}. "
            "This is a temporary state, not a permanent outage.",
            "Open the site once in a browser, wait until it loads, then scan again. To avoid cold starts for real "
            "visitors, use a paid (always-on) instance or a lighter start-up.")
    elif state == "temporary_error":
        add("Temporary server error (not recovered)", HIGH,
            f"The start page kept answering HTTP {res.status_code}{tried}. A 502/503/504 is usually temporary "
            "(overload, maintenance or a restarting app), but it did not recover during the scan.",
            "Check the hosting status page and the application logs, then scan again in a few minutes.")
    elif state == "persistent_error":
        detail = sig["detail"] if sig else f"The start page returned HTTP {res.status_code}{tried}."
        add("Persistent server error", CRITICAL, detail,
            "Check the application and web-server error logs, recent deployments and upstream services "
            "(database, APIs). On free hosting also check memory limits.")
    elif state == "bot_protection":
        add("Automated access blocked by bot protection", LOW,
            f"{sig['detail']} Real visitors using a browser are probably not affected, but the site could not be "
            "analysed.",
            f"If this is your site, allow the WebCheck user agent in your {sig['provider']} settings (for example a "
            "WAF skip rule), or scan a page that is not protected.")
    elif state == "access_restricted":
        add("Start page requires authorization", MEDIUM,
            f"The start page returned HTTP {res.status_code}. WebCheck only scans publicly accessible pages and does "
            "not log in.", "Scan a public page, or make the page public if it should be.")
    elif state == "rate_limited":
        add("Rate limited by the server", LOW, f"The server answered HTTP 429 (too many requests){tried}.",
            "Wait a few minutes and scan again, or relax the rate limit for the WebCheck user agent.")
    elif state == "not_found":
        add("Start page not found" if res.status_code in (404, 410) else "Start page returns client error", HIGH,
            f"The start page returned HTTP {res.status_code}.",
            "Make sure the URL is correct and the page is published and publicly accessible.")
    else:  # available
        if wake_seconds > 0:
            add("Slow cold start (hosting sleep)", LOW,
                f"The site was asleep and took about {wake_seconds:.0f}s to wake up "
                f"({sig['provider'] if sig else 'hosting platform'} free-tier sleep). WebCheck waited and the scan "
                "continued normally.",
                "Expect the first visitor after 15 idle minutes to wait. Use an always-on instance for a public demo, "
                "or open the site a minute before presenting it.",
                evidence=" → ".join(f"{a['status'] or a['error_kind']}" for a in attempts))
        elif n > 1:
            add("Temporary server error recovered", INFO,
                f"The first request failed ({attempts[0]['status'] or attempts[0]['error_kind']}) but attempt {n} "
                "succeeded, so the site is available.",
                "No action needed if this is rare; frequent transient errors point to an overloaded server.",
                evidence=" → ".join(f"{a['status'] or a['error_kind']}" for a in attempts))
        if res.redirects:
            add("Start URL redirects", INFO,
                f"The start URL redirected {len(res.redirects)} time(s) and finally landed on {res.final_url}.",
                "No action required. Linking directly to the final URL saves visitors a round trip.",
                evidence=" → ".join([r["from"] for r in res.redirects] + [res.final_url]))

    avail.summary = STATE_LABELS[state] + (f" – HTTP {res.status_code}" if res.status_code else "") + tried
    avail.status = status_from_findings(avail.findings)
    checks.append(avail)

    info = {
        "state": state,
        "state_label": STATE_LABELS[state],
        "attempts": attempts,
        "wake_wait_s": wake_seconds,
        "hosting_signal": ({k: sig[k] for k in ("kind", "provider", "label", "evidence")} if sig else None),
    }
    if state != "available":
        return res, checks, info

    # --- Response time ---------------------------------------------------------
    speed = CheckResult("response_time", "Response time", "Availability")
    ms = res.elapsed_ms or 0
    if ms >= VERY_SLOW_MS:
        speed.findings.append(Finding(
            "response_time", "Very slow response", "Availability", MEDIUM, res.final_url,
            f"The start page took {ms:.0f} ms to respond.",
            "Investigate server-side performance: caching, database queries, hosting capacity and a CDN.",
            evidence=f"{ms:.0f} ms", locations=[{"page": res.final_url, "where": "HTTP response"}]))
    elif ms >= SLOW_MS:
        speed.findings.append(Finding(
            "response_time", "Slow response", "Availability", LOW, res.final_url,
            f"The start page took {ms:.0f} ms to respond (target: under {SLOW_MS} ms).",
            "Consider page caching, compressing responses and using a CDN.",
            evidence=f"{ms:.0f} ms", locations=[{"page": res.final_url, "where": "HTTP response"}]))
    speed.summary = f"{ms:.0f} ms" + (" (measured after the cold start)" if wake_seconds else "")
    speed.status = status_from_findings(speed.findings)
    checks.append(speed)

    # --- HTTPS -------------------------------------------------------------------
    https = CheckResult("https", "HTTPS in use", "Security")
    if urlsplit(res.final_url).scheme != "https":
        https.findings.append(Finding(
            "https", "Site not served over HTTPS", "Security", MEDIUM, res.final_url,
            "The site is delivered over plain HTTP, so traffic can be read or modified in transit.",
            "Install a TLS certificate (for example a free one from Let's Encrypt) and redirect all HTTP traffic "
            "to HTTPS.", locations=[{"page": res.final_url, "where": "URL scheme"}]))
        https.summary = "Served over HTTP"
    else:
        https.summary = "Served over HTTPS"
    https.status = status_from_findings(https.findings)
    checks.append(https)

    return res, checks, info
