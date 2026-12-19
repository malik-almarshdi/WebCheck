"""End-to-end scanner behaviour against the local fixture site."""
import fixture_site
from scanner import ScanOptions, prepare_url, run_scan


def _by_type(result, issue_type):
    return [f for f in result["findings"] if f["issue_type"] == issue_type]


def _path(f, site):
    return f["url"].replace(site, "")


def test_valid_site_scan(scan_result, site):
    r = scan_result
    assert r["site_reachable"] and r["site_up"]
    assert r["availability"]["status_code"] == 200
    assert r["availability"]["response_time_ms"] > 0
    pages = {p["final_url"].replace(site, "") for p in r["pages"]}
    assert {"/", "/about", "/no-title", "/no-meta", "/new", "/deep/1", "/deep/2"} <= pages
    s = r["summary"]
    assert s["pages_scanned"] == len(r["pages"])
    assert s["links_checked"] > 0 and s["images_checked"] > 0
    assert s["total_issues"] == sum(v for k, v in s["severity_counts"].items() if k != "info")
    assert s["passed_checks"] + s["failed_checks"] + s["warning_checks"] + s["skipped_checks"] == len(r["checks"])


def test_depth_limit_and_no_external_crawl(scan_result, site):
    pages = {p["final_url"].replace(site, "") for p in scan_result["pages"]}
    assert "/deep/3" not in pages  # depth 3 limit (/ → about → deep/1 → deep/2)
    assert all(p["final_url"].startswith(site) for p in scan_result["pages"])


def test_page_limit(site):
    r = run_scan(prepare_url(site + "/"), ScanOptions.from_dict({"max_pages": 2}))
    assert r["summary"]["pages_scanned"] == 2
    assert any(f["issue_type"] == "Page limit reached" for f in r["findings"])


def test_broken_links_detected(scan_result, site):
    broken = {_path(f, site): f for f in scan_result["findings"] if f["check_id"] == "broken_links" and f["severity"] != "info"}
    assert broken["/missing-page"]["severity"] == "medium" and broken["/missing-page"]["evidence"] == "HTTP 404"
    assert broken["/server-error"]["severity"] == "high" and broken["/server-error"]["evidence"] == "HTTP 500"
    assert broken["/to-metadata"]["issue_type"] == "Link redirects to blocked destination"
    # working links and redirects that resolve are not reported
    for ok in ("/about", "/old", "/no-title", "/"):
        assert ok not in broken
    assert broken["/missing-page"]["source_page"].rstrip("/") == site


def test_broken_images_detected(scan_result, site):
    imgs = {_path(f, site): f for f in scan_result["findings"] if f["check_id"] == "broken_images" and f["severity"] != "info"}
    assert "/img/missing.png" in imgs and imgs["/img/missing.png"]["evidence"] == "HTTP 404"
    assert "/img/fake.png" in imgs and imgs["/img/fake.png"]["issue_type"] == "Image URL does not return an image"
    assert "/img/ok.png" not in imgs
    assert _by_type(scan_result, "External images not checked")


def test_missing_and_empty_title(scan_result, site):
    missing = [_path(f, site) for f in _by_type(scan_result, "Missing page title")]
    empty = [_path(f, site) for f in _by_type(scan_result, "Empty page title")]
    assert missing == ["/no-title"]
    assert empty == ["/no-meta"]
    assert all(f["severity"] == "medium" for f in _by_type(scan_result, "Missing page title"))


def test_missing_meta_description(scan_result, site):
    missing = [_path(f, site) for f in _by_type(scan_result, "Missing meta description")]
    assert missing == ["/no-meta"]
    assert all(f["severity"] == "low" for f in _by_type(scan_result, "Missing meta description"))


def test_missing_alt_attributes(scan_result, site):
    alt = {_path(f, site): f for f in _by_type(scan_result, "Images missing alt attribute")}
    assert set(alt) == {"/", "/no-title"}       # /about uses alt="" (decorative) which is valid
    assert alt["/no-title"]["description"].startswith("2 image(s)")
    assert alt["/"]["description"].startswith("1 image(s)")


def test_security_headers_are_warnings_not_vulnerabilities(scan_result):
    hdr = [f for f in scan_result["findings"] if f["check_id"].startswith("header_")]
    names = {f["issue_type"] for f in hdr}
    assert "Missing Content-Security-Policy header" in names
    assert "Missing X-Frame-Options header" in names
    assert "Missing X-Content-Type-Options header" not in names   # fixture sends nosniff
    assert all(f["severity"] in ("low", "info") for f in hdr)
    assert all("not a confirmed vulnerability" in f["description"] for f in hdr if f["severity"] == "low")


def test_no_critical_for_metadata_or_headers(scan_result):
    for f in scan_result["findings"]:
        if f["category"] in ("SEO", "Accessibility", "Security"):
            assert f["severity"] not in ("critical", "high"), f


def test_forms_never_submitted(scan_result):
    assert fixture_site.POSTS_RECEIVED == []


def test_unreachable_site_connection_refused(site):
    # nothing listens on port 9 of the loopback interface
    r = run_scan(prepare_url("http://127.0.0.1:9/"))
    assert not r["site_reachable"]
    f = r["findings"][0]
    assert f["issue_type"] == "Connection failure" and f["severity"] == "critical"
    assert "Connection refused" in f["description"]
    assert r["availability"]["state"] == "connection_failure"
    assert r["summary"]["skipped_checks"] == 6   # 5 content checks + security headers
    assert r["summary"]["pages_scanned"] == 0


def test_start_page_404_is_high(site):
    r = run_scan(prepare_url(site + "/does-not-exist"))
    assert r["site_reachable"] and not r["site_up"]
    assert _by_type(r, "Start page not found")[0]["severity"] == "high"
    assert r["availability"]["state"] == "not_found"


def test_cancellation(site):
    import threading
    ev = threading.Event()
    ev.set()
    r = run_scan(prepare_url(site + "/"), cancel_event=ev)
    assert r["cancelled"] is True
    assert r["summary"]["pages_scanned"] == 0
