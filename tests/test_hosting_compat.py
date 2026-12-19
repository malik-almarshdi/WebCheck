"""Real-world hosting compatibility: cold starts, transient errors, platform/bot-protection
responses and precise failure states.

The /host/* routes of the fixture site emulate documented and widely reported
behaviour of hosting platforms (Render free tier: ``x-render-routing``
header; Cloudflare challenges: ``cf-mitigated: challenge``). They are
emulations: the real services were not reachable from the test environment.
"""
import uuid

import pytest

import fixture_site
from scanner import ScanOptions, prepare_url, run_scan, website_checker
from scanner.http_client import USER_AGENT, RateLimiter, SafeHttpClient
from scanner.response_analysis import detect_signal, is_retryable, parse_retry_after


@pytest.fixture(autouse=True)
def fast_waits(monkeypatch):
    """Keep the real retry *logic* but shrink the pauses so tests run quickly."""
    monkeypatch.setattr(website_checker, "WAKE_POLL_PAUSES", (0.05,))
    monkeypatch.setattr(website_checker, "WAKE_WAIT_SECONDS", 1.0)
    monkeypatch.setattr(website_checker, "GENERIC_5XX_PAUSES", (0.05, 0.05))


def _k():
    return uuid.uuid4().hex[:8]


def _scan(site, path, **opts):
    return run_scan(prepare_url(site + path), ScanOptions.from_dict({"max_pages": 3, **opts}),
                    client=SafeHttpClient(rate_limiter=RateLimiter(0)))


def _hits(path_with_query):
    return fixture_site.HITS.get(path_with_query, 0)


def _avail_issue(r):
    return [f for f in r["findings"] if f["check_id"] == "availability" and f["severity"] != "info"]


# ---------------------------------------------------------------- the reported bug
def test_render_cold_start_is_waited_out_and_scan_continues(site):
    """Regression for the reported bug: a sleeping Render free service answers 503 +
    x-render-routing: hibernate-pending-wake. WebCheck used to stop with 0 pages."""
    k = _k()
    r = _scan(site, f"/host/render-sleep?k={k}&n=2")
    a = r["availability"]
    assert a["state"] == "available"
    assert r["site_up"] and r["summary"]["pages_scanned"] >= 1
    assert [x["status"] for x in a["attempts"]] == [503, 503, 200]
    assert a["hosting_signal"]["kind"] == "render_waking" and a["hosting_signal"]["provider"] == "Render"
    note = [f for f in r["findings"] if f["issue_type"] == "Slow cold start (hosting sleep)"]
    assert note and note[0]["severity"] == "low"
    assert "x-render-routing" not in str(r["checks"])  # platform page headers are not judged as site headers


def test_render_hold_switches_to_plain_accept_while_waking(site):
    """While waking, WebCheck asks as a plain client so the platform can hold the request."""
    r = _scan(site, f"/host/render-hold?k={_k()}")
    assert r["availability"]["state"] == "available"
    assert [x["status"] for x in r["availability"]["attempts"]] == [503, 200]


def test_render_still_asleep_after_wait_is_temporary_not_critical(site):
    r = _scan(site, f"/host/render-forever?k={_k()}")
    a = r["availability"]
    assert a["state"] == "waking_up"
    assert a["state_label"].startswith("Temporarily unavailable")
    issue = _avail_issue(r)[0]
    assert issue["issue_type"] == "Website still waking up (hosting cold start)"
    assert issue["severity"] == "high"                      # temporary, so not "critical"
    assert "Open the site once in a browser" in issue["solution"]
    assert len(a["attempts"]) >= 3 and a["wake_wait_s"] >= 1.0
    assert r["summary"]["pages_scanned"] == 0


def test_render_wake_error_is_persistent_server_error(site):
    r = _scan(site, f"/host/render-wake-error?k={_k()}")
    assert r["availability"]["state"] == "persistent_error"
    assert _avail_issue(r)[0]["issue_type"] == "Persistent server error"


@pytest.mark.parametrize("path,label", [
    ("/host/render-suspended", "Service suspended by the hosting provider"),
    ("/host/render-nodeploy", "No live deployment"),
])
def test_suspended_or_undeployed_service_is_not_retried(site, path, label):
    key = f"{path}?k={_k()}"
    r = _scan(site, key)
    assert r["availability"]["state"] == "suspended"
    assert _avail_issue(r)[0]["issue_type"] == label and _avail_issue(r)[0]["severity"] == "critical"
    assert _hits(key) == 1                                   # persistent: exactly one request


# ---------------------------------------------------------------- generic transient errors
@pytest.mark.parametrize("code", [502, 503, 504])
def test_single_transient_gateway_error_is_not_an_outage(site, code):
    key = f"/host/flaky?k={_k()}&n=1&code={code}"
    r = _scan(site, key)
    assert r["availability"]["state"] == "available"
    assert [x["status"] for x in r["availability"]["attempts"]] == [code, 200]
    assert any(f["issue_type"] == "Temporary server error recovered" and f["severity"] == "info"
               for f in r["findings"])


def test_retry_after_header_is_honoured(site):
    import time
    t = time.monotonic()
    r = _scan(site, f"/host/retry-after?k={_k()}")
    assert r["availability"]["state"] == "available"
    assert time.monotonic() - t >= 0.9                       # waited the requested 1 s


@pytest.mark.parametrize("code", [502, 503, 504])
def test_gateway_error_that_never_recovers_is_temporary_server_error(site, code):
    key = f"/host/status?code={code}&k={_k()}"
    r = _scan(site, key)
    assert r["availability"]["state"] == "temporary_error"
    assert r["availability"]["state_label"] == "Temporary server error"
    assert _hits(key) == website_checker.GENERIC_5XX_ATTEMPTS  # bounded retries
    issue = _avail_issue(r)[0]
    assert issue["issue_type"] == "Temporary server error (not recovered)" and issue["severity"] == "high"


def test_http_500_is_persistent_and_not_retried(site):
    key = f"/host/status?code=500&k={_k()}"
    r = _scan(site, key)
    assert r["availability"]["state"] == "persistent_error"
    assert _avail_issue(r)[0]["severity"] == "critical"
    assert _hits(key) == 1


def test_dropped_connection_is_retried_once(site):
    r = _scan(site, f"/host/drop?k={_k()}&n=1")
    assert r["availability"]["state"] == "available"
    assert r["availability"]["attempts"][0]["error_kind"] == "connection"


def test_inner_page_and_link_transient_errors_are_retried(site):
    k = _k()
    r = _scan(site, f"/host/flaky-link-page?k={k}")
    broken = [f for f in r["findings"] if f["check_id"] == "broken_links" and f["severity"] != "info"]
    assert broken == []                                      # one 503 then 200 -> not broken


# ---------------------------------------------------------------- protection layers / access
@pytest.mark.parametrize("path", ["/host/cf-challenge", "/host/cf-503"])
def test_cloudflare_challenge_is_reported_not_bypassed(site, path):
    key = f"{path}?k={_k()}"
    r = _scan(site, key)
    assert r["availability"]["state"] == "bot_protection"
    issue = _avail_issue(r)[0]
    assert issue["issue_type"] == "Automated access blocked by bot protection"
    assert issue["severity"] == "low"
    assert "does not solve or bypass" in issue["description"]
    assert _hits(key) == 1                                   # no retry storm against a protection layer


@pytest.mark.parametrize("code,state", [(401, "access_restricted"), (403, "access_restricted"),
                                        (429, "rate_limited"), (404, "not_found"), (418, "not_found")])
def test_client_errors_map_to_distinct_states(site, code, state):
    r = _scan(site, f"/host/status?code={code}&k={_k()}")
    assert r["availability"]["state"] == state


def test_dns_failure_state(monkeypatch):
    """A domain that stops resolving between validation and the scan is a DNS failure."""
    import socket
    real = socket.getaddrinfo
    calls = {"n": 0}

    def flaky(host, *a, **kw):
        if host == "gone.example.com":
            calls["n"] += 1
            if calls["n"] == 1:
                return real("93.184.216.34", *a, **kw)
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return real(host, *a, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", flaky)
    r = run_scan(prepare_url("https://gone.example.com/"))
    assert r["availability"]["state"] == "dns_failure"
    assert _avail_issue(r)[0]["issue_type"] == "DNS resolution failure"


def test_connection_refused_state():
    r = run_scan(prepare_url("http://127.0.0.1:9/"))
    assert r["availability"]["state"] == "connection_failure"
    assert len(r["availability"]["attempts"]) == 2           # one retry for connection problems


def test_security_headers_not_judged_on_platform_error_pages(site):
    r = _scan(site, f"/host/render-suspended?k={_k()}")
    assert not any(f["check_id"].startswith("header_") for f in r["findings"])
    assert {c["check_id"]: c["status"] for c in r["checks"]}["security_headers"] == "skipped"


# ---------------------------------------------------------------- headers / classification units
def test_request_headers_are_honest_and_browser_compatible(site):
    """Normal, browser-compatible headers that still clearly identify WebCheck."""
    assert USER_AGENT.startswith("Mozilla/5.0 (compatible; WebCheck/")
    h = {k.lower(): v for k, v in SafeHttpClient()._session().headers.items()}
    assert h["user-agent"] == USER_AGENT
    assert h["accept"].startswith("text/html") and "*/*" in h["accept"]
    assert "en" in h["accept-language"] and "ar" in h["accept-language"]
    assert "gzip" in h["accept-encoding"]
    assert "sec-ch-ua" not in h and "sec-fetch-mode" not in h      # no browser impersonation
    assert "Chrome/" not in USER_AGENT and "Safari/" not in USER_AGENT
    res = SafeHttpClient(rate_limiter=RateLimiter(0)).fetch(site + "/about")
    assert res.status_code == 200


@pytest.mark.parametrize("headers,status,body,kind,transient", [
    ({"x-render-routing": "hibernate-pending-wake"}, 503, b"", "render_waking", True),
    ({"X-Render-Routing": "hibernate-wake-error"}, 503, b"", "render_wake_error", True),
    ({"x-render-routing": "suspend-by-user"}, 503, b"", "render_suspended", False),
    ({"x-render-routing": "suspend"}, 503, b"", "render_suspended", False),
    ({"x-render-routing": "no-deploy"}, 502, b"", "render_no_deploy", False),
    ({"server": "cloudflare", "cf-mitigated": "challenge"}, 403, b"", "bot_challenge", False),
    ({"server": "cloudflare"}, 503, b"<title>Just a moment...</title>", "bot_challenge", False),
    ({"x-sucuri-id": "1"}, 403, b"", "bot_challenge", False),
])
def test_signal_detection(headers, status, body, kind, transient):
    sig = detect_signal(status, headers, body)
    assert sig["kind"] == kind and sig["transient"] is transient
    assert is_retryable(status, sig) is transient


def test_plain_cloudflare_503_without_challenge_is_ordinary_transient():
    assert detect_signal(503, {"server": "cloudflare"}, b"origin is down") is None
    assert is_retryable(503, None) and is_retryable(502, None) and is_retryable(504, None)
    assert not is_retryable(500, None) and not is_retryable(404, None)


def test_retry_after_parsing():
    assert parse_retry_after("3", 5) == 3.0
    assert parse_retry_after("120", 5) == 5.0                 # capped
    assert parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT", 5) is None
    assert parse_retry_after(None, 5) is None and parse_retry_after("-1", 5) is None


# ---------------------------------------------------------------- JS-rendered shell
def test_js_rendered_spa_shell_is_explained(site):
    r = _scan(site, "/spa")
    f = [x for x in r["findings"] if x["issue_type"] == "JavaScript-rendered page"]
    assert f and f[0]["severity"] == "info" and "does not run JavaScript" in f[0]["description"]
    normal = _scan(site, "/about")
    assert not any(x["issue_type"] == "JavaScript-rendered page" for x in normal["findings"])


# ---------------------------------------------------------------- exact locations + impact
def test_every_finding_has_impact_and_location(scan_result):
    for f in scan_result["findings"]:
        assert f["impact"], f["issue_type"]
        assert f["locations"], f["issue_type"]


def test_broken_link_location_has_line_and_snippet(scan_result, site):
    f = next(x for x in scan_result["findings"] if x["url"] == site + "/missing-page")
    loc = f["locations"][0]
    assert loc["page"].rstrip("/") == site
    html = fixture_site.PAGES["/"]
    expected_line = next(i for i, line in enumerate(html.splitlines(), 1) if '"/missing-page"' in line)
    assert loc["line"] == expected_line
    assert loc["snippet"] == '<a href="/missing-page">Missing</a>'


def test_missing_alt_lists_each_image_with_line(scan_result, site):
    f = next(x for x in scan_result["findings"]
             if x["issue_type"] == "Images missing alt attribute" and x["url"].endswith("/no-title"))
    assert len(f["locations"]) == 2 and all(loc["line"] and "<img" in loc["snippet"] for loc in f["locations"])


def test_title_and_meta_locations(scan_result):
    missing = next(x for x in scan_result["findings"] if x["issue_type"] == "Missing page title")
    assert "<head>" in missing["locations"][0]["where"]
    empty = next(x for x in scan_result["findings"] if x["issue_type"] == "Empty page title")
    assert empty["locations"][0]["snippet"] == "<title></title>" and empty["locations"][0]["line"] == 1


def test_wake_wait_is_configurable_and_clamped(monkeypatch):
    monkeypatch.setenv("WEBCHECK_WAKE_WAIT_SECONDS", "30")
    assert website_checker._wake_wait_from_env() == 30
    monkeypatch.setenv("WEBCHECK_WAKE_WAIT_SECONDS", "9999")
    assert website_checker._wake_wait_from_env() == 240
    monkeypatch.setenv("WEBCHECK_WAKE_WAIT_SECONDS", "abc")
    assert website_checker._wake_wait_from_env() == 90


def test_pdf_contains_diagnosis_impact_and_locations(site):
    import io

    from pypdf import PdfReader

    from reporting.pdf_report import generate_pdf
    r = _scan(site, f"/host/render-forever?k={_k()}")
    buf = io.BytesIO()
    generate_pdf(r, buf)
    text = "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(buf.getvalue())).pages)
    for expected in ("Temporarily unavailable", "Request timeline", "Hosting signal", "hibernate-pending-wake",
                     "waited", "Why it matters", "Location:"):
        assert expected in text, expected
    assert "woke up after" not in text

    r = _scan(site, "/")
    buf = io.BytesIO()
    generate_pdf(r, buf)
    text = "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(buf.getvalue())).pages)
    assert '<a href="/missing-page">Missing</a>' in text and "line " in text
