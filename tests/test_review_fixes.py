"""Regression tests for issues found in the v1.0 code review."""
import io
import os
import socket
import threading
import time

import pytest
from pypdf import PdfReader

from scanner import ScanOptions, prepare_url, run_scan
from scanner.crawler import CrawlResult, Page, normalize_url, parse_page
from scanner.http_client import RateLimiter, SafeHttpClient
from scanner.url_safety import UnsafeURLError, normalize_input_url, validate_url


# ---------------------------------------------------------------- URL handling
def test_scheme_detection_ignores_urls_inside_query_string():
    url = validate_url(normalize_input_url("example.com/?next=http://other.com"), resolve=False).url
    assert url == "https://example.com/?next=http://other.com"


def test_host_with_port_but_no_scheme_gets_https():
    assert normalize_input_url("example.com:8443/x") == "https://example.com:8443/x"


@pytest.mark.parametrize("url", ["http://example.com:0/", "http://example.com:99999/", "http://example.com:abc/"])
def test_invalid_ports_rejected(url):
    with pytest.raises(UnsafeURLError):
        validate_url(url, resolve=False)


def test_ipv6_literal_is_bracketed_after_normalisation():
    assert normalize_url("http://[64:ff9b::d818:3912]:8080/a#frag") == "http://[64:ff9b::d818:3912]:8080/a"
    assert normalize_url("https://[2606:4700::1]:443/") == "https://[2606:4700::1]/"


# ---------------------------------------------------------------- crawler / checks
def _parse(html):
    crawl = CrawlResult("https://a.com/", "a.com")
    page = Page("https://a.com/", "https://a.com/", 0, 200, 1.0, "text/html", {})
    parse_page(page, html, crawl)
    return page


def test_svg_title_is_not_the_document_title():
    page = _parse("<html><head></head><body><svg><title>icon</title></svg></body></html>")
    assert page.has_title_tag is False


def test_real_title_found_even_after_svg_title():
    page = _parse("<html><body><svg><title>icon</title></svg></body><title>Real</title></html>")
    assert page.title == "Real"


def test_svg_title_page_reported_missing_title(site):
    r = run_scan(prepare_url(site + "/svg-title"), ScanOptions.from_dict({"max_depth": 0}))
    assert [f["issue_type"] for f in r["findings"] if f["check_id"] == "page_title"] == ["Missing page title"]


def test_http_429_is_not_reported_as_broken_and_slows_down(site):
    client = SafeHttpClient(rate_limiter=RateLimiter(0.0))
    r = run_scan(prepare_url(site + "/rl-page"), ScanOptions.from_dict({"max_depth": 0}), client=client)
    links = [f for f in r["findings"] if f["check_id"] == "broken_links"]
    assert [f["issue_type"] for f in links] == ["Link not verified (rate limited)"]
    assert links[0]["severity"] == "info"
    assert r["summary"]["broken_links"] == 0
    assert client.rate_limiter.min_interval >= 0.5          # backed off


def test_non_html_start_page_is_explained(site):
    r = run_scan(prepare_url(site + "/img/ok.png"))
    assert r["site_up"]
    assert any(f["issue_type"] == "Start URL is not an HTML page" for f in r["findings"])


def test_scan_time_limit_produces_partial_result(site):
    opts = ScanOptions.from_dict({})
    opts.max_duration = 0.0001
    time.sleep(0.001)
    r = run_scan(prepare_url(site + "/"), opts)
    assert r["timed_out"] is True and r["cancelled"] is False
    assert any(f["issue_type"] == "Scan time limit reached" for f in r["findings"])


def test_cancel_stops_queued_link_checks(site):
    """All link checks are queued up front; once cancelled, the queued ones must not run."""
    ev = threading.Event()
    calls = []
    client = SafeHttpClient(rate_limiter=RateLimiter(0))
    real = client.check

    def slow_check(url, stop=None):
        calls.append(url)
        time.sleep(0.3)             # keep the 4 workers busy while the rest wait in the queue
        ev.set()                    # user cancels while those are in flight
        return real(url, stop=stop)

    client.check = slow_check
    r = run_scan(prepare_url(site + "/"), ScanOptions.from_dict({"max_pages": 1, "max_depth": 0}),
                 cancel_event=ev, client=client)
    assert r["cancelled"]
    assert len(calls) == 4          # 7 links were queued; only the 4 already running executed


def test_external_images_skipped_by_default_and_checked_when_enabled(site, monkeypatch):
    real = socket.getaddrinfo

    def fake(host, *a, **kw):
        return real("127.0.0.1", *a, **kw) if host == "cdn.example.org" else real(host, *a, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    monkeypatch.setenv("WEBCHECK_DEV_ALLOW_HOSTS", "127.0.0.1,cdn.example.org")
    opts = {"max_pages": 1, "max_depth": 0}

    off = run_scan(prepare_url(site + "/"), ScanOptions.from_dict(opts))
    assert any(f["issue_type"] == "External images not checked" for f in off["findings"])
    assert not any(f["url"].startswith("https://cdn.example.org") for f in off["findings"])

    on = run_scan(prepare_url(site + "/"), ScanOptions.from_dict({**opts, "check_external_images": True}))
    ext = [f for f in on["findings"] if f["url"] == "https://cdn.example.org/pic.png"]
    assert ext and ext[0]["issue_type"] == "Broken image"      # nothing listens on 127.0.0.1:443
    assert on["summary"]["images_checked"] == off["summary"]["images_checked"] + 1


def test_option_parsing_is_strict():
    assert ScanOptions.from_dict({"check_external_images": "yes"}).check_external_images is False
    assert ScanOptions.from_dict({"max_pages": 10_000}).max_pages == 50
    assert ScanOptions.from_dict({"max_pages": "abc"}).max_pages == 20
    assert ScanOptions.from_dict({"max_depth": -3}).max_depth == 0


# ---------------------------------------------------------------- web app
def test_cross_site_post_is_rejected(client, site):
    r = client.post("/api/scan", json={"url": site}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    r = client.post("/api/scan", json={"url": site}, headers={"Origin": "null"})
    assert r.status_code == 403


def test_same_origin_post_is_allowed(client, site):
    r = client.post("/api/scan", json={"url": site + "/", "options": {"max_pages": 1}},
                    headers={"Origin": "http://localhost"})
    assert r.status_code == 202


def test_api_input_validation(client):
    # review R-09: form bodies are refused before the route runs (415), so a cross-site form cannot reach it
    assert client.post("/api/scan", data="url=x", content_type="application/x-www-form-urlencoded").status_code == 415
    assert client.post("/api/scan", json=["not", "a", "dict"]).status_code == 400
    assert client.post("/api/scan", json={"url": 123}).status_code == 400


def test_json_errors_for_api(client):
    r = client.get("/api/scan")
    assert r.status_code == 405 and r.get_json()["ok"] is False
    assert client.get("/api/nope").get_json()["ok"] is False
    assert client.get("/nope").status_code == 404


def test_health_and_version(client):
    from version import __version__
    assert client.get("/healthz").get_json() == {"ok": True, "status": "ok"}       # SEC-12: no version in public
    assert __version__ in client.get("/").get_data(as_text=True)


def _wait(client, scan_id):
    for _ in range(300):
        scan = client.get(f"/api/scan/{scan_id}").get_json()["scan"]
        if scan["status"] not in ("queued", "running"):
            return scan
        time.sleep(0.1)
    raise AssertionError("scan did not finish")


def test_pdf_concurrent_downloads_keep_no_copy_on_disk(client, site, tmp_path):
    """Concurrent downloads all succeed. Since the QA phase no copy is written (security review SEC-09: a file in
    reports/ sat outside row-level security, retention and backups); this test used to require one."""
    client.application.config["REPORTS_DIR"] = str(tmp_path)
    scan_id = client.post("/api/scan", json={"url": site + "/",
                                             "options": {"max_pages": 3}}).get_json()["scan"]["id"]
    _wait(client, scan_id)
    out = []

    def dl():
        out.append(client.get(f"/api/scan/{scan_id}/report.pdf"))

    threads = [threading.Thread(target=dl) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert all(r.status_code == 200 and r.data[:5] == b"%PDF-" for r in out)
    assert os.listdir(tmp_path) == []


def test_leftover_reports_are_all_pruned(tmp_path):
    """SEC-09: no PDF copy is written any more, so every copy found at start is a leftover, old or new (FR-08)."""
    from app import _prune_reports
    old = tmp_path / "old.pdf"
    new = tmp_path / "new.pdf"
    keep = tmp_path / "notes.txt"
    for f in (old, new, keep):
        f.write_bytes(b"%PDF-")
    past = time.time() - 2 * 24 * 3600
    os.utime(old, (past, past))
    _prune_reports(str(tmp_path))
    assert not old.exists() and not new.exists() and keep.exists()


# ---------------------------------------------------------------- PDF content
def test_pdf_embeds_unicode_font_and_handles_arabic(site):
    from reporting.pdf_report import FONT, _visual, generate_pdf
    assert FONT == "WC-Sans"
    r = run_scan(prepare_url(site + "/ar"), ScanOptions.from_dict({"max_pages": 2}))
    dup = [f for f in r["findings"] if f["issue_type"] == "Duplicate page title"]
    assert dup and "منصة" in dup[0]["evidence"]
    shaped = _visual("منصة إدارة الأزمات")
    assert shaped != "منصة إدارة الأزمات" and any(0xFE70 <= ord(ch) <= 0xFEFF for ch in shaped)
    buf = io.BytesIO()
    generate_pdf(r, buf)
    data = buf.getvalue()
    assert data[:5] == b"%PDF-" and b"DejaVuSans" in data
    text = "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(data)).pages)
    assert "Duplicate page title" in text


def test_pdf_notes_partial_results(scan_result):
    from reporting.pdf_report import generate_pdf
    res = dict(scan_result, timed_out=True)
    buf = io.BytesIO()
    generate_pdf(res, buf)
    text = "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(buf.getvalue())).pages)
    assert "time limit" in text


def test_per_ip_scan_rate_limit(client, site, monkeypatch):
    import jobs
    monkeypatch.setattr(jobs, "START_RATE_LIMIT", (2, 600))
    codes = []
    for _ in range(3):
        r = client.post("/api/scan", json={"url": site + "/", "options": {"max_pages": 1, "max_depth": 0}})
        codes.append(r.status_code)
        if r.status_code == 202:
            _wait(client, r.get_json()["scan"]["id"])
    assert codes == [202, 202, 429]
    assert "Too many scans" in r.get_json()["error"]
