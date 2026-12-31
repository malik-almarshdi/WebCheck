"""QA phase: detection gaps from the blind benchmark and the Juice Shop baseline, positive and negative cases.

The analysis is tested against canned answers (a fake client), never against a deliberately vulnerable server:
each case says what a response looks like and whether WebCheck must report it.
"""
from urllib.parse import parse_qsl, urlsplit

from scanner import browser_checks as bc
from scanner.http_client import FetchResult
from scanner.security_extra import (check_boolean_sqli, check_exposed_files, check_login_rate_limit,
                                    check_open_redirect, check_reflection)

BASE = "http://127.0.0.1:9"


class Fake:
    """``answer(method, url, body) -> (status, headers, content_type, body)``; every request is recorded."""

    def __init__(self, answer):
        self.answer, self.seen = answer, []

    def _res(self, method, url, body=None):
        self.seen.append((method, url, body))
        status, headers, ctype, data = self.answer(method, url, body)
        return FetchResult(requested_url=url, final_url=url, status_code=status, headers=headers,
                           content_type=ctype, body=data if isinstance(data, bytes) else data.encode())

    def fetch(self, url):
        return self._res("GET", url)

    def api_request(self, url, method="GET", body=None, extra_headers=None, allow_unsafe=False):
        assert method == "GET" or allow_unsafe
        return self._res(method, url, body)


def q(url, name):
    return dict(parse_qsl(urlsplit(url).query, keep_blank_values=True)).get(name, "")


HTML = "text/html; charset=utf-8"


# ---- boolean-based SQL injection --------------------------------------------------------------------------------
def _lookup(evaluates_sql: bool):
    """A booking lookup: "exists" for the real reference. With evaluates_sql the value is placed in SQL, so an
    appended true condition still matches and a false one does not; otherwise the value is compared as text."""
    def answer(method, url, body):
        ref = q(url, "ref")
        if evaluates_sql and ref.startswith("HR-1001' AND '"):
            a, b = ref[len("HR-1001' AND '"):].split("'='")
            found = a == b.rstrip("'")
        else:
            found = ref == "HR-1001"
        return 200, {}, HTML, f"<p>Reference: {ref}</p><p>{'A booking exists.' if found else 'No booking.'}</p>"
    return answer


def test_boolean_sqli_found_when_true_and_false_conditions_differ():
    c = check_boolean_sqli(Fake(_lookup(True)), [BASE + "/lookup?ref=HR-1001"])
    assert c.status == "failed" and c.findings[0].check_id == "sqli_boolean" and c.findings[0].severity == "high"


def test_boolean_sqli_not_reported_when_the_value_is_only_compared_as_text():
    fake = Fake(_lookup(False))
    c = check_boolean_sqli(fake, [BASE + "/lookup?ref=HR-1001"])
    assert c.status == "passed" and not c.findings
    assert all(" OR " not in q(u, "ref") for _, u, _ in fake.seen)          # only AND conditions are ever sent


def test_boolean_sqli_skips_pages_that_change_on_every_load():
    n = {"i": 0}

    def answer(method, url, body):
        n["i"] += 1
        return 200, {}, HTML, f"<p>request {n['i']}</p>"
    c = check_boolean_sqli(Fake(answer), [BASE + "/news?id=4"])
    assert not c.findings and "skipped" in c.summary


# ---- XSS in an attribute value ------------------------------------------------------------------------------------
def _attribute(encode_quotes: bool):
    def answer(method, url, body):
        v = q(url, "guest").replace("<", "&lt;").replace(">", "&gt;")
        if encode_quotes:
            v = v.replace('"', "&quot;").replace("'", "&#x27;")
        return 200, {}, HTML, f'<form><input name="guest" value="{v}"></form>'
    return answer


def test_attribute_breakout_found_when_quotes_are_not_encoded():
    c = check_reflection(Fake(_attribute(False)), [BASE + "/book?guest=Ann"])
    assert [f.issue_type for f in c.findings] == ["Input breaks out of an HTML attribute"]


def test_attribute_value_with_encoded_quotes_is_not_reported():
    assert not check_reflection(Fake(_attribute(True)), [BASE + "/book?guest=Ann"]).findings


# ---- exposed files behind a single-page app's catch-all ------------------------------------------------------------
INDEX = "<!doctype html><html><head><title>Shop</title></head><body><app-root></app-root></body></html>"


def _spa(listing: bool):
    def answer(method, url, body):
        path = urlsplit(url).path
        if listing and path == "/ftp":
            return 200, {}, HTML, "<title>listing directory /ftp</title><a href=\"/ftp/legal.md\">legal.md</a>"
        if listing and path == "/metrics":
            return 200, {}, "text/plain", "# HELP http_requests_total Requests\n# TYPE http_requests_total counter\n"
        if path == "/robots.txt":
            return 200, {}, "text/plain", "User-agent: *\nDisallow: /ftp\n"
        return 200, {}, HTML, INDEX                       # every other path: the app's index page
    return answer


def test_exposed_files_are_judged_behind_a_catch_all():
    c = check_exposed_files(Fake(_spa(True)), BASE + "/")
    titles = {(f.issue_type, urlsplit(f.url).path) for f in c.findings}
    assert ("Directory listing", "/ftp") in titles and ("Metrics endpoint exposed", "/metrics") in titles
    assert c.status != "skipped" and "ignored" in c.summary


def test_catch_all_pages_alone_are_not_reported_as_files():
    assert not check_exposed_files(Fake(_spa(False)), BASE + "/").findings


# ---- open redirect with a substring allow-list ---------------------------------------------------------------------
def _redirect(substring_check: bool):
    allowed = "https://github.com/example/project"

    def answer(method, url, body):
        to = q(url, "to")
        ok = (allowed in to) if substring_check else (to == allowed)
        return (302, {"Location": to}, HTML, "") if ok else (406, {}, HTML, "Unrecognized target URL")
    return answer


def test_open_redirect_through_a_substring_allow_list():
    c = check_open_redirect(Fake(_redirect(True)), [BASE + "/redirect?to=https://github.com/example/project"])
    assert [f.issue_type for f in c.findings] == ["Open redirect"]


def test_exact_allow_list_is_not_reported():
    assert not check_open_redirect(Fake(_redirect(False)),
                                   [BASE + "/redirect?to=https://github.com/example/project"]).findings


# ---- sign-in rate limiting (opt-in probe) --------------------------------------------------------------------------
LOGIN = ('<form method="post" action="/login"><input type="hidden" name="csrf" value="tok123">'
         '<input type="email" name="email"><input type="password" name="password"><button>Sign in</button></form>')


def _login(limit_after: int | None, first_status: int = 401):
    n = {"posts": 0}

    def answer(method, url, body):
        if method == "GET":
            return 200, {}, HTML, LOGIN
        n["posts"] += 1
        sent = dict(parse_qsl(body.decode()))
        assert sent["csrf"] == "tok123" and sent["email"].startswith("wc-ratelimit-") and \
            sent["email"].endswith("@invalid.example")                      # never a real account
        if limit_after is not None and n["posts"] > limit_after:
            return 429, {"Retry-After": "60"}, HTML, "Too many attempts"
        return first_status, {}, HTML, "Wrong e-mail or password"
    return answer


def test_missing_rate_limit_is_reported():
    c = check_login_rate_limit(lambda: Fake(_login(None)), BASE + "/login")
    assert c.status == "failed" and c.findings[0].issue_type == "No sign-in rate limiting observed"
    assert c.findings[0].severity == "medium" and "15 failed sign-ins" in c.findings[0].description


def test_rate_limit_is_recognised():
    c = check_login_rate_limit(lambda: Fake(_login(5)), BASE + "/login")
    assert c.status == "passed" and "attempt 6: HTTP 429" in c.summary


def test_probe_refused_by_the_form_is_not_judged():
    c = check_login_rate_limit(lambda: Fake(_login(None, first_status=403)), BASE + "/login")
    assert c.status == "warning" and not c.findings


# ---- browser: DOM signals, objects, single-page denial ------------------------------------------------------------
def test_search_field_rendered_as_markup_and_dialogs_are_reported():
    data = {"search_probes": [{"url": BASE + "/#/", "field": "q", "after": BASE + "/#/search?q=x", "hit": True},
                              {"url": BASE + "/#/about", "hit": False}],
            "pages": [{"url": BASE + "/#/reviews", "dialogs": [{"type": "alert", "message": "1"}]},
                      {"url": BASE + "/#/about"}]}
    (c,) = bc.script_signals(data)
    assert [(f.issue_type, f.severity) for f in c.findings] == [
        ("Search text rendered as markup (DOM-based or reflected XSS)", "high"),
        ("Page opened a JavaScript dialog by itself", "medium")]
    (quiet,) = bc.script_signals({"search_probes": [{"url": BASE + "/", "hit": False}], "pages": [{"url": BASE}]})
    assert not quiet.findings


def test_object_of_another_owner_is_high_public_or_own_objects_are_not_reported():
    row = {"url": BASE + "/rest/basket/6", "own_owner": "UserId=6", "neighbours": [
        {"url": BASE + "/rest/basket/5", "status": 200, "json": True, "owner": "UserId=5", "anonymous_status": 401}]}
    (c,) = bc.object_access({"object_probes": [row]}, standard_account=True)
    assert [(f.issue_type, f.severity) for f in c.findings] == [
        ("Signed-in user can read another user's object (IDOR)", "high")]
    # QA-04: without knowing the account is an ordinary user's (an admin may read others' objects): Medium
    assert bc.object_access({"object_probes": [row]})[0].findings[0].severity == "medium"
    public = {**row, "neighbours": [{**row["neighbours"][0], "anonymous_status": 200}]}
    own = {**row, "neighbours": [{**row["neighbours"][0], "owner": "UserId=6"}]}
    missing = {**row, "neighbours": [{"url": BASE + "/rest/basket/5", "status": 404}]}
    for r in (public, own, missing):
        assert not bc.object_access({"object_probes": [r]})[0].findings
    unknown = {**row, "own_owner": None, "neighbours": [{**row["neighbours"][0], "owner": None}]}
    assert bc.object_access({"object_probes": [unknown]})[0].findings[0].severity == "medium"


def test_single_page_app_refusal_counts_as_denied_only_when_explicit():
    target = BASE + "/"
    refused = {"restricted": [{"path": "/#/administration", "status": 200, "final_url": BASE + "/#/administration",
                               "text": "Account\n 403\nYou are not allowed to access this page!"}]}
    (c,) = bc.access_control(refused, target, None)
    assert c.status == "passed" and [(f.issue_type, f.severity) for f in c.findings] == [
        ("Restricted pages refused only by a message in the page", "info")]          # QA-06: said, not hidden
    shown = {"restricted": [{"path": "/#/administration", "status": 200, "final_url": BASE + "/#/administration",
                             "text": "Administration\nRegistered users\nCustomer feedback"}]}
    assert bc.access_control(shown, target, None)[0].findings[0].issue_type == "Restricted page reachable with this role"
    moved = {"restricted": [{"path": "/#/administration", "status": 200, "final_url": BASE + "/#/login", "text": ""}]}
    assert not bc.access_control(moved, target, None)[0].findings      # the app's router sent us elsewhere


def test_hash_routes_are_pages_of_their_own():
    from webcheck.browser.child import _hash_route, _page_key, _page_url, _pattern
    assert _hash_route(BASE + "/#/search?q=x") == "/search?q=x" and _hash_route(BASE + "/page#top") == ""
    assert _page_key(BASE + "/#/about") != _page_key(BASE + "/#/contact")
    assert _page_key(BASE + "/page#top") == _page_key(BASE + "/page")
    assert _page_url(BASE + "/page#top") == BASE + "/page"
    assert _pattern(BASE + "/#/order/12") == _pattern(BASE + "/#/order/13") != _pattern(BASE + "/#/basket")


def test_database_error_probe_uses_a_sample_for_an_empty_value():
    from scanner.security_extra import check_db_errors

    def answer(method, url, body):
        v = q(url, "q")
        if v.endswith("'") and len(v) > 1:                # a lone quote happens to form valid SQL here
            return 500, {}, HTML, '<title>Error: SQLITE_ERROR: near "%": syntax error</title>'
        return 200, {}, "application/json", '{"status":"success","data":[]}'
    c = check_db_errors(Fake(answer), [BASE + "/rest/products/search?q="])
    assert [f.check_id for f in c.findings] == ["sqli_indicators"]


# ---- API object-level authorisation -------------------------------------------------------------------------------
def _orders_api(enforces_owner: bool, public: bool = False):
    import json as _json
    spec = {"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "servers": [{"url": BASE}],
            "security": [{"bearer": []}],
            "paths": {"/api/orders/{id}": {"get": {"parameters": [
                {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}, "example": 7}],
                "responses": {"200": {"description": "ok"}, "401": {"description": "no"},
                              "404": {"description": "no"}}}}}}
    owners = {6: "guest-b", 7: "guest-a", 8: "guest-c"}

    def answer(method, url, body):
        path = urlsplit(url).path
        if path == "/openapi.json":
            return 200, {}, "application/json", _json.dumps(spec)
        oid = int(path.rsplit("/", 1)[1]) if path.rsplit("/", 1)[1].isdigit() else None
        if oid not in owners:
            return 404, {}, "application/json", "{}"
        authed = answer.headers.get("Authorization") == "Bearer good"
        if not authed and not public:
            return 401, {}, "application/json", '{"error": "sign in"}'
        if enforces_owner and owners[oid] != "guest-a":
            return 404, {}, "application/json", "{}"
        return 200, {}, "application/json", _json.dumps({"id": oid, "guest_id": owners[oid]})
    answer.headers = {}
    return answer


class _HeaderFake(Fake):
    def api_request(self, url, method="GET", body=None, extra_headers=None, allow_unsafe=False):
        self.answer.headers = extra_headers or {}
        return super().api_request(url, method, body, extra_headers, allow_unsafe)


def _run_orders(standard=True, **kw):
    from scanner.api_tests import run_api_tests
    fake = _HeaderFake(_orders_api(**kw))
    checks, _ = run_api_tests(fake, BASE + "/openapi.json", BASE, {"Authorization": "Bearer good"}, anon_client=fake,
                              standard_account=standard)
    return [f for c in checks for f in c.findings if f.check_id == "idor"]


def test_api_returns_another_users_object():
    found = _run_orders(enforces_owner=False)
    assert [(f.issue_type, f.severity) for f in found] == [("API returns another user's object (IDOR)", "high")]
    assert _run_orders(standard=False, enforces_owner=False)[0].severity == "medium"        # QA-04


def test_api_that_checks_ownership_or_serves_public_data_is_not_reported():
    assert _run_orders(enforces_owner=True) == []
    assert _run_orders(enforces_owner=False, public=True) == []


def test_output_elements_are_not_fields_that_need_labels():
    data = {"pages": [{"url": BASE + "/#/complain", "inventory": {"forms": [{"action": BASE + "/", "method": "post",
             "inputs": [{"name": "", "type": "output", "hasLabel": False},
                        {"name": "file", "type": "file", "hasLabel": True}], "hidden_names": ["csrf"]}]}}]}
    assert not [f for c in bc.forms(data) for f in c.findings if f.issue_type == "Form fields without labels"]
    data["pages"][0]["inventory"]["forms"][0]["inputs"].append({"name": "rating", "type": "range", "hasLabel": False})
    assert [f for c in bc.forms(data) for f in c.findings if f.issue_type == "Form fields without labels"]


def test_example_for_another_operations_id_falls_back_to_the_documented_example():
    import json as _json

    from scanner.api_tests import run_api_tests
    spec = {"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "servers": [{"url": BASE}],
            "paths": {"/rooms/{id}": {"get": {"parameters": [
                {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}, "example": 1}],
                "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {
                    "type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}}}}},
                    "404": {"description": "no"}}}}}}

    def answer(method, url, body):
        path = urlsplit(url).path
        if path == "/openapi.json":
            return 200, {}, "application/json", _json.dumps(spec)
        if path == "/rooms/1":
            return 200, {}, "application/json", '{"title": "Sea view"}'     # does not match its schema
        return 404, {}, "application/json", "{}"
    fake = Fake(answer)
    checks, _ = run_api_tests(fake, BASE + "/openapi.json", BASE, examples={"id": "1001"}, anon_client=fake)
    assert any(f.issue_type == "Response does not match its schema" for c in checks for f in c.findings)


# ---- negative cases the independent review's mutation checks asked for (QA-07) ----------------------------------
def test_boolean_sqli_not_reported_when_the_app_ignores_the_suffix():
    """Every variant gives the original page (the app strips what follows the value): nothing differs, so the
    guard "the false condition must change the page" must hold."""
    def answer(method, url, body):
        ref = q(url, "ref").split("'")[0].split(" ")[0]
        return 200, {}, HTML, f"<p>{'A booking exists.' if ref == 'HR-1001' else 'No booking.'}</p>"
    assert not check_boolean_sqli(Fake(answer), [BASE + "/lookup?ref=HR-1001"]).findings


def test_backup_path_from_robots_behind_a_catch_all_is_not_a_finding():
    def answer(method, url, body):
        if urlsplit(url).path == "/robots.txt":
            return 200, {}, "text/plain", "User-agent: *\nDisallow: /db.sql\n"
        return 200, {}, HTML, INDEX                      # the app page for every path, /db.sql included
    c = check_exposed_files(Fake(answer), BASE + "/")
    assert not c.findings
