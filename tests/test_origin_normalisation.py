"""Review NR-09: stored, job and browser origins are compared in one normalised form, and a malformed one never
matches anything."""
import pytest

from webcheck.browser.child import _authenticate, _crawlable, _origin, _same_origin
from webcheck.browser_authorizations import origin_of_url


@pytest.mark.parametrize("url,origin", [
    ("https://Example.COM/x", "https://example.com"),
    ("https://example.com:443/", "https://example.com"),
    ("http://example.com:80", "http://example.com"),
    ("https://example.com./a", "https://example.com"),
    ("http://user:pw@example.com/", "http://example.com"),
    ("HTTPS://EXAMPLE.com:8443/", "https://example.com:8443"),
    ("http://[::1]:8080/", "http://[::1]:8080"),
])
def test_both_normalisers_agree(url, origin):
    assert _origin(url) == origin
    assert origin_of_url(url) == origin


@pytest.mark.parametrize("bad", ["", "ftp://example.com/", "javascript:alert(1)", "https://example.com:99999/",
                                 "https:///nohost", "about:blank", "data:text/html,x",
                                 # review SR-06: Chromium reads these as evil.example
                                 "https://evil.example\\@example.com/", "https://evil.example\\.example.com/",
                                 "http://u:p\\@example.com/"])
def test_malformed_addresses_match_nothing(bad):
    assert _origin(bad) == "" and origin_of_url(bad) is None
    assert not _same_origin(bad, bad)                 # "" == "" must not count as the same origin
    assert not _same_origin(bad, "https://example.com")
    assert not _crawlable(bad, bad)


def test_an_unnormalised_target_still_matches_the_browsers_addresses():
    """Before: 'https://Example.com:443' never matched what Chromium reports, so pages were dropped."""
    assert _crawlable("https://example.com/about", "https://Example.com:443")
    assert _same_origin("https://example.com/", "https://example.com.:443")
    assert not _crawlable("https://example.com.evil.test/", "https://example.com")
    assert not _crawlable("https://example.com:8443/", "https://example.com")
    assert not _crawlable("http://example.com/", "https://example.com")


def test_sign_in_refuses_a_malformed_target_origin():
    class NoContext:                                  # nothing may be touched
        def __getattr__(self, name):
            raise AssertionError(f"the browser context was used: {name}")
    out = _authenticate(NoContext(), {"target_origin": "not an origin"},
                        {"kind": "form_login", "username": "u", "password": "p"}, "/tmp", [])
    assert out["ok"] is False and "not a valid" in out["error"]


def test_a_backslash_in_the_path_is_harmless():
    assert _origin("https://example.com/a\\b") == "https://example.com"
    assert origin_of_url("https://example.com/a\\b?x=\\") == "https://example.com"


def test_all_normalisers_agree_on_trailing_dots_and_backslashes():
    """Review SR-07: the credential vault and the API tests use the same form."""
    from scanner.api_tests import origin_of
    from webcheck.vault import VaultError, normalize_origin
    assert normalize_origin("https://Example.com.:443/x") == "https://example.com" == _origin("https://example.com./")
    assert origin_of("https://example.com./a") == origin_of("https://example.com/b") == ("https", "example.com", 443)
    with pytest.raises(VaultError):
        normalize_origin("https://evil.example\\@example.com/")


def test_signed_in_state_is_carried_without_the_password():
    """Review SR-05: cookies, local-storage items and IndexedDB records that hold the password stay behind."""
    from webcheck.browser.child import _without_secret
    pw = "Pw-Ex4mple/secret"
    state = {"cookies": [{"name": "sid", "value": "abc"}, {"name": "c", "value": "Pw-Ex4mple%2Fsecret"}],
             "origins": [{"origin": "https://app.example",
                          "localStorage": [{"name": "k", "value": pw}, {"name": "keep", "value": "ok"}],
                          "indexedDB": [{"name": "app", "stores": [{"name": "s", "records": [
                              {"key": "k", "value": {"nested": [pw]}}, {"key": "t", "value": "fine"}]}]}]}]}
    out, dropped, wiped = _without_secret(state, [pw])
    assert pw not in repr(out) and "Pw-Ex4mple%2Fsecret" not in repr(out) and not wiped
    assert out["cookies"] == [{"name": "sid", "value": "abc"}]
    o = out["origins"][0]
    assert o["localStorage"] == [{"name": "keep", "value": "ok"}]
    assert o["indexedDB"][0]["stores"][0]["records"] == [{"key": "t", "value": "fine"}]
    assert dropped == 3
    same, n, w = _without_secret(state, ["x"])      # too short to search for: unchanged
    assert same is state and n == 0 and not w


@pytest.mark.parametrize("stored", [
    "my pass!",                                               # plain
    "my%20pass!",                                             # encodeURIComponent (leaves ! unescaped)
    "my+pass%21",                                             # form encoding
    '{"pw":"my pass!"}',                                      # JSON
    '"{\\"pw\\":\\"my pass!\\"}"',                            # JSON inside JSON
    "dXNlcjpteSBwYXNzIQ==",                                   # base64 of "user:my pass!"
    "dXNlcjpteSBwYXNzIQ",                                     # base64 without padding
])
def test_encoded_copies_are_recognised(stored):
    """Review WB-05."""
    from webcheck.browser.child import _without_secret
    state = {"cookies": [], "origins": [{"origin": "https://a.example",
                                         "localStorage": [{"name": "k", "value": stored}, {"name": "ok", "value": "1"}]}]}
    out, dropped, wiped = _without_secret(state, ["my pass!"])
    assert dropped == 1 and not wiped and out["origins"][0]["localStorage"] == [{"name": "ok", "value": "1"}], out


@pytest.mark.parametrize("pw", ["name", "value", "true", "origin", "secure"])
def test_a_password_equal_to_a_key_name_wipes_nothing(pw):
    """Review WB-06: only values are compared, so a password that looks like the layout's key names is harmless."""
    from webcheck.browser.child import _without_secret
    state = {"cookies": [{"name": "sid", "value": "abc", "secure": True}],
             "origins": [{"origin": "https://a.example", "localStorage": [{"name": "k", "value": "v"}]}]}
    out, dropped, wiped = _without_secret(state, [pw])
    assert out == state and dropped == 0 and not wiped


def test_a_password_in_a_database_name_carries_nothing():
    from webcheck.browser.child import _without_secret
    pw = "Pw-Ex4mple/secret"
    state = {"cookies": [{"name": "a", "value": "b"}],
             "origins": [{"origin": "https://a.example", "localStorage": [],
                          "indexedDB": [{"name": "db-" + pw, "stores": [{"name": "s", "records": []}]}]}]}
    out, n, wiped = _without_secret(state, [pw])
    assert out == {"cookies": [], "origins": []} and wiped


@pytest.mark.parametrize("stored", [
    "Basic dXNlcjpteSBwYXNzIQ==",                              # an Authorization value (WB-15)
    "a=1&t=dXNlcjpteSBwYXNzIQ&b=2",                            # base64 inside a query string
    "eyJhbGciOiJub25lIn0.eyJwdyI6Im15IHBhc3MhIn0.c2ln",        # JWT-like, the password in the payload
    "6d792070617373 21".replace(" ", ""),                      # hex of "my pass!"
    "my&#32;pass&#33;",                                        # HTML entities
])
def test_tokens_inside_values_are_decoded(stored):
    from webcheck.browser.child import _without_secret
    state = {"cookies": [], "origins": [{"origin": "https://a.example",
                                         "localStorage": [{"name": "k", "value": stored}, {"name": "ok", "value": "1"}]}]}
    out, dropped, wiped = _without_secret(state, ["my pass!"])
    assert dropped == 1 and not wiped and out["origins"][0]["localStorage"] == [{"name": "ok", "value": "1"}], out


def test_deeply_nested_values_are_dropped_not_a_crash():
    """Review WB-18: a hostile page's value nested thousands of levels deep."""
    from webcheck.browser.child import _without_secret
    deep = "x"
    for _ in range(3000):
        deep = [deep]
    state = {"cookies": [], "origins": [{"origin": "https://a.example",
                                         "localStorage": [{"name": "k", "value": "[" * 100000 + "]" * 100000},
                                                          {"name": "ok", "value": "1"}],
                                         "indexedDB": [{"name": "app", "stores": [{"name": "s", "records": [
                                             {"key": "deep", "value": deep}, {"key": "t", "value": "fine"}]}]}]}]}
    out, dropped, wiped = _without_secret(state, ["my pass!"])
    assert not wiped
    assert out["origins"][0]["indexedDB"][0]["stores"][0]["records"] == [{"key": "t", "value": "fine"}]
    assert {"name": "ok", "value": "1"} in out["origins"][0]["localStorage"]


@pytest.mark.parametrize("pw", ["shop", "example", "1798"])
def test_metadata_fields_are_not_compared(pw):
    """Review WB-18: a password that matches a cookie's domain, path or expiry drops nothing."""
    from webcheck.browser.child import _without_secret
    state = {"cookies": [{"name": "sid", "value": "abc", "domain": "shop.example", "path": "/shop",
                          "expires": 1798765432.5, "sameSite": "Lax"}],
             "origins": [{"origin": "https://shop.example", "localStorage": [{"name": "k", "value": "v"}]}]}
    out, dropped, wiped = _without_secret(state, [pw])
    assert out == state and dropped == 0 and not wiped


def test_unknown_fields_are_not_carried_and_metadata_copies_drop():
    """Review WB-22: only Playwright's known fields are carried; an exact copy in a metadata field drops the entry."""
    from webcheck.browser.child import _without_secret
    pw = "Pw-Ex4mple/secret"
    state = {"cookies": [{"name": "a", "value": "b", "path": pw}, {"name": "c", "value": "d", "extra": pw}],
             "origins": [{"origin": "https://a.example", "sessionStorage": [{"name": "k", "value": pw}],
                          "localStorage": [], "indexedDB": [{"name": "app", "version": 1, "stores": [
                              {"name": "s", "keyPath": "id", "records": [], "extra": pw}]}]}]}
    out, dropped, wiped = _without_secret(state, [pw])
    assert pw not in repr(out) and not wiped
    assert out["cookies"] == [{"name": "c", "value": "d"}] and dropped == 1
    assert "sessionStorage" not in out["origins"][0]
    assert out["origins"][0]["indexedDB"][0]["stores"][0] == {"name": "s", "keyPath": "id", "records": []}


def test_too_deep_json_in_a_string_and_huge_values_are_dropped():
    """Review WB-22: JSON nested past the cap inside a string value, and values too large to decode."""
    import json as _json
    from webcheck.browser.child import MAX_DECODE, _without_secret
    pw = "my pass!"
    deep = pw
    for _ in range(70):
        deep = [deep]
    state = {"cookies": [], "origins": [{"origin": "https://a.example", "localStorage": [
        {"name": "deep", "value": _json.dumps(deep)}, {"name": "big", "value": "x" * (MAX_DECODE + 1)},
        {"name": "ok", "value": "1"}]}]}
    out, dropped, wiped = _without_secret(state, [pw])
    assert dropped == 2 and not wiped and out["origins"][0]["localStorage"] == [{"name": "ok", "value": "1"}]


def test_a_state_too_costly_to_check_carries_nothing(monkeypatch):
    """Review WB-23: many costly values exhaust the budget; nothing is carried and the wipe is reported."""
    import webcheck.browser.child as child
    monkeypatch.setattr(child, "DECODE_BUDGET", 10_000)
    value = ("%25" * 100 + "+" * 100 + "&amp;" * 100)
    state = {"cookies": [], "origins": [{"origin": "https://a.example",
                                         "localStorage": [{"name": f"k{i}", "value": value + str(i)} for i in range(50)]}]}
    out, dropped, wiped = child._without_secret(state, ["my pass!"])
    assert wiped and out == {"cookies": [], "origins": []}
