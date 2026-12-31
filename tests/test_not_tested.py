"""Final verification pass: a check that tested nothing is never reported as passed.

A check with zero pages, requests, parameters, cookies or components is reported as skipped with a
"Not tested" summary, and is left out of the pass/fail counts. A check that tested something keeps its status.
"""
from scanner.findings import FAILED, PASSED, SKIPPED, WARNING, CheckResult, Finding, LOW


def test_zero_units_is_not_passed():
    c = CheckResult("sqli_boolean", "Boolean-based SQL injection", "Security", PASSED,
                    "0 parameter(s) tested with true/false conditions (0 requests)", [], tested=0)
    d = c.to_dict()
    assert d["status"] == SKIPPED
    assert d["summary"].startswith("Not tested:")
    assert d["tested"] == 0
    assert c.final_status() == SKIPPED


def test_units_tested_keeps_passed():
    d = CheckResult("cookie_attributes", "Cookie attributes", "Security", PASSED, "2 cookie(s) checked", [],
                    tested=2).to_dict()
    assert d["status"] == PASSED and d["tested"] == 2 and not d["summary"].startswith("Not tested")


def test_uncounted_checks_unchanged():
    d = CheckResult("https", "HTTPS", "Security", PASSED, "Served over HTTPS").to_dict()
    assert d["status"] == PASSED and "tested" not in d


def test_findings_are_never_hidden_by_zero_count():
    f = Finding("x", "t", "Security", LOW, "https://a.example.test/", "d", "r")
    for status in (FAILED, WARNING):
        assert CheckResult("x", "X", "Security", status, "s", [f], tested=0).to_dict()["status"] == status


def test_seo_checks_on_api_without_html_pages_are_not_tested():
    from scanner.crawler import CrawlResult
    from scanner.seo_checker import check_alt_text, check_js_rendering, check_meta_descriptions, check_titles
    crawl = CrawlResult(start_url="https://api.example.test/", base_host="api.example.test")
    for c in (check_titles(crawl), check_meta_descriptions(crawl), check_alt_text(crawl)[0], check_js_rendering(crawl)):
        assert c.to_dict()["status"] == SKIPPED, c.check_id


def test_scan_counts_use_the_reported_status():
    """The summary counters agree with the per-check statuses that the report shows."""
    import scanner.engine as engine
    src = open(engine.__file__).read()
    assert "c.final_status() == PASSED" in src and "c.status == PASSED" not in src


def test_api_report_lists_operations_not_executed():
    from scanner import api_tests
    import inspect
    src = inspect.getsource(api_tests.run_api_tests)
    for reason in ("data-changing; not authorised for this website", "unsafe path in the specification",
                   "would leave the website's origin", "the scan was stopped", "over the limit of"):
        assert reason in src


class _Failing:
    def api_request(self, *a, **k):
        from types import SimpleNamespace
        return SimpleNamespace(error="connection refused", headers={}, status_code=None, body=b"")
    fetch = api_request


def test_probes_that_could_not_be_sent_are_not_passed():
    from scanner.security_extra import check_cors, check_error_handling
    for c in (check_cors(_Failing(), "https://a.example.test/"), check_error_handling(_Failing(), "https://a.example.test/")):
        assert c.to_dict()["status"] == SKIPPED, c.check_id
