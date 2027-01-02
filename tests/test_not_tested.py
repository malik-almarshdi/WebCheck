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
    assert d["summary"].startswith("Not tested — ")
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


def test_probes_that_could_not_be_sent_are_not_passed():
    from scanner.security_extra import check_cors, check_error_handling
    for c in (check_cors(_Down(), "https://a.example.test/"), check_error_handling(_Down(), "https://a.example.test/")):
        assert c.to_dict()["status"] == SKIPPED, c.check_id


# ---------------------------------------------------------------- probes whose requests got no answer (FR-01)
from types import SimpleNamespace  # noqa: E402

PAGES = ["https://a.example.test/search?q=1", "https://a.example.test/go?next=https://a.example.test/x",
         "https://a.example.test/item?id=5"]


def _nothing(*_a, **_k):
    return SimpleNamespace(error="connection reset", status_code=None, headers={}, body=b"", is_html=False,
                           content_type=None, final_url=None)


class _Down:
    fetch = api_request = staticmethod(_nothing)


def test_http_probes_without_any_answer_are_not_passed():
    from scanner import security_extra as se
    checks = [se.check_reflection(_Down(), PAGES), se.check_db_errors(_Down(), PAGES),
              se.check_boolean_sqli(_Down(), PAGES), se.check_exposed_files(_Down(), "https://a.example.test/"),
              se.check_open_redirect(_Down(), PAGES)]
    for c in checks:
        d = c.to_dict()
        assert d["status"] == SKIPPED and d["tested"] == 0, (c.check_id, d)
    assert "did not answer" in checks[2].summary


def _ok(body=b"<html><body>ok</body></html>", status=200):
    return SimpleNamespace(error=None, status_code=status, headers={"Content-Type": "text/html"}, body=body,
                           is_html=True, content_type="text/html", final_url=None)


class _Up:
    def fetch(self, url, *a, **k):
        return _ok(status=404 if "webcheck-missing" in url or url.endswith((".env", ".git/HEAD")) else 200)

    def api_request(self, url, *a, **k):
        return _ok(status=200)


def test_http_probes_with_answers_are_counted():
    from scanner import security_extra as se
    c = se.check_reflection(_Up(), PAGES)
    assert c.tested and c.tested > 0 and c.to_dict()["status"] == PASSED


def test_unread_certificate_is_not_passed(monkeypatch):
    from scanner import security_extra as se
    monkeypatch.setattr(se, "_certificate_days_left", lambda *a: None)
    first = SimpleNamespace(final_url="https://a.example.test/")
    assert se.check_transport(None, "https://a.example.test/", first).to_dict()["status"] == SKIPPED


def test_hsts_over_http_is_not_passed():
    from scanner.security_checker import check_security_headers
    hsts = [c for c in check_security_headers("http://a.example.test/", {}) if c.check_id == "header_hsts"][0]
    d = hsts.to_dict()
    assert d["status"] == SKIPPED and d["issue_count"] == 1          # the Info note is kept


# ---------------------------------------------------------------- API operation list (FR-03, FR-05)
import json as _json  # noqa: E402


def _spec(n_get: int, extra_paths: dict | None = None) -> bytes:
    paths = {f"/r{i}": {"get": {"responses": {"200": {"description": "ok"}}}} for i in range(n_get)}
    paths.update(extra_paths or {})
    return _json.dumps({"openapi": "3.0.0", "info": {"title": "t", "version": "1"},
                        "servers": [{"url": "https://api.example.test"}], "paths": paths}).encode()


class _Api:
    def __init__(self, spec, answer=True):
        self.spec, self.answer = spec, answer

    def fetch(self, url, *a, **k):
        return SimpleNamespace(error=None, status_code=200, headers={}, body=self.spec, content_type="application/json",
                               is_html=False, final_url=url)

    def api_request(self, url, method="GET", **k):
        if not self.answer:
            return _nothing()
        return SimpleNamespace(error=None, status_code=200, headers={"Content-Type": "application/json"},
                               body=b"{}", content_type="application/json", is_html=False, final_url=url)


def _run(client, **kw):
    from scanner.api_tests import run_api_tests
    return run_api_tests(client, "https://api.example.test/openapi.json", "https://api.example.test", {},
                         anon_client=client, **kw)


def test_every_operation_listed_once_with_reason():
    from scanner.api_tests import MAX_OPERATIONS
    spec = _spec(MAX_OPERATIONS + 5, {"/w": {"post": {"responses": {"200": {"description": "ok"}}}},
                                      "//evil.example/x": {"get": {"responses": {"200": {"description": "ok"}}}}})
    checks, log = _run(_Api(spec))
    ops = log["operations"]
    assert len(ops) == MAX_OPERATIONS + 7 and len({o["operation"] for o in ops}) == len(ops)
    first = ops[:sum(o["executed"] for o in ops)]
    assert all(o["executed"] for o in first)                         # tested operations come first (FR-03)
    reasons = {o["reason"] for o in ops if not o["executed"]}
    assert any(r.startswith("over the limit") for r in reasons)
    contract = [c for c in checks if c.check_id == "api_contract"][0]
    assert contract.tested == sum(o["executed"] for o in ops)


def test_stopped_scan_lists_remaining_operations():
    import threading
    stop = threading.Event()
    stop.set()
    checks, log = _run(_Api(_spec(3)), stop=stop)
    assert [o["reason"] for o in log["operations"]] == ["the scan was stopped"] * 3
    assert [c for c in checks if c.check_id == "api_contract"][0].to_dict()["status"] == SKIPPED


def test_operations_without_an_answer_are_attempted_not_tested():
    checks, log = _run(_Api(_spec(2), answer=False))
    assert not any(o["executed"] for o in log["operations"])
    assert all(o["reason"].startswith("attempted, no response") for o in log["operations"])
    by = {c.check_id: c.to_dict() for c in checks}
    assert by["api_auth"]["status"] == SKIPPED and by["api_performance"]["status"] == SKIPPED


def test_report_lists_operations_and_truncation():
    from flask import Flask, render_template_string
    tpl = open("templates/report.html", encoding="utf-8").read()
    start = tpl.index("{% if extended.api %}")
    end = tpl.index("{% else %}Not configured{% endif %}", start) + len("{% else %}Not configured{% endif %}")
    app = Flask(__name__)
    api = {"requests": 2, "spec_url": "https://api.example.test/o.json", "operations_documented": 3,
           "operations_executed": 1, "skipped_unsafe": 1, "operations_not_listed": 1,
           "operations": [{"operation": "GET /a<script>", "executed": True, "status": 200, "reason": None},
                          {"operation": "POST /b", "executed": False, "status": None,
                           "reason": "data-changing; not authorised for this website"}]}
    with app.app_context():
        html = render_template_string("{% autoescape true %}" + tpl[start:end] + "{% endautoescape %}",
                                      extended={"api": api})
    assert "1 of 3 documented operation(s) executed" in html and "Not executed</strong> — data-changing" in html
    assert "1 further operation(s) not listed" in html and "<script>" not in html


# ---------------------------------------------------------------- score version (FR-04)
def test_category_with_nothing_to_measure_says_so():
    from webcheck.scoring import SCORE_VERSION, compute
    checks = [CheckResult("alt_text", "Image alt text", "Accessibility", PASSED, "0/0 images", [], tested=0).to_dict(),
              CheckResult("availability", "Availability", "Availability", PASSED, "up", []).to_dict()]
    s = compute({"checks": checks, "findings": [], "availability": {"state": "available"}})
    acc = [c for c in s["categories"] if c["key"] == "accessibility"][0]
    assert SCORE_VERSION == 3 and acc["measured"] is False and "nothing to measure" in acc["explanation"]


# ---------------------------------------------------------------- FR-09
def test_specification_without_operations_is_a_warning_not_passed():
    checks, log = _run(_Api(_spec(0)))
    spec = [c for c in checks if c.check_id == "api_spec"][0].to_dict()
    assert spec["status"] == WARNING and spec["issue_count"] == 1
    assert log["operations"] == []


def test_paths_beyond_the_read_limit_are_counted_and_listed():
    from scanner.api_tests import MAX_OPERATIONS, MAX_PATHS
    checks, log = _run(_Api(_spec(MAX_PATHS + 3)))
    ops = log["operations"]
    assert len(ops) == MAX_PATHS + 3 and len({o["operation"] for o in ops}) == len(ops)
    unread = [o for o in ops if "not read" in (o["reason"] or "")]
    assert [o["operation"] for o in unread] == [f"GET /r{i}" for i in range(MAX_PATHS, MAX_PATHS + 3)]
    by = {c.check_id: c for c in checks}
    assert f"{MAX_PATHS + 3} operation(s)" in by["api_spec"].summary and "not read" in by["api_spec"].summary
    assert by["api_spec"].to_dict()["status"] == PASSED
    assert by["api_contract"].summary.startswith(f"{MAX_OPERATIONS} of {MAX_PATHS + 3} documented operation(s)")


def test_huge_specification_keeps_the_api_log_bounded():
    """N-1 (review of the FR-09 fix): unread operations are counted, but only the first MAX_UNREAD_LISTED listed."""
    from scanner.api_tests import MAX_OPERATIONS, MAX_PATHS, MAX_UNREAD_LISTED
    n = MAX_PATHS + MAX_UNREAD_LISTED + 40
    checks, log = _run(_Api(_spec(n)))
    assert len(log["operations"]) == MAX_PATHS + MAX_UNREAD_LISTED
    assert log["operations_documented"] == n and log["operations_unread_not_listed"] == 40
    by = {c.check_id: c for c in checks}
    assert by["api_contract"].summary.startswith(f"{MAX_OPERATIONS} of {n} documented operation(s)")
    assert f"{n - MAX_OPERATIONS} other operation(s) not executed" in by["api_contract"].summary


def test_report_meta_counts_what_the_report_does_not_list():
    """Info note from the FR-09 confirmation: the engine-level formula, checked directly."""
    from webcheck.engines import REPORT_OPERATIONS, api_report_meta
    ops = [{"operation": f"GET /r{i}", "executed": i < 60, "status": 200 if i < 60 else None,
            "reason": None if i < 60 else "x"} for i in range(4000)]
    exchange = {"operations": ops, "operations_documented": 9000, "operations_unread_not_listed": 5000,
                "requests": [{}] * 61, "skipped_unsafe": 0}
    m = api_report_meta(exchange, "https://api.example.test/o.json", False)
    assert m["operations_executed"] == 60 and len(m["operations"]) == REPORT_OPERATIONS
    assert m["operations_not_listed"] == 9000 - REPORT_OPERATIONS and m["requests"] == 61
    small = api_report_meta({"operations": ops[:5], "requests": []}, None, False)
    assert small["operations_documented"] == 5 and small["operations_not_listed"] == 0
