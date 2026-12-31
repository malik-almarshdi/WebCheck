"""Public Suffix List matching (review RV-02): the official upstream test vectors, the pin, and the wildcard rule."""
import os
import re

import pytest

from webcheck import public_suffix as psl
from webcheck.browser_authorizations import TargetError, registrable_domain, validate_scope

VECTORS = os.path.join(os.path.dirname(__file__), "data_test_psl.txt")
_CALL = re.compile(r"^checkPublicSuffix\((null|'[^']*'),\s*(null|'[^']*')\);?\s*$")


def _vectors():
    out = []
    with open(VECTORS, encoding="utf-8") as fh:
        for line in fh:
            m = _CALL.match(line.strip())
            if m:
                a, b = (None if g == "null" else g[1:-1] for g in m.groups())
                out.append((a, b))
    return out


def _checked(host):
    """The upstream harness's semantics: None for no input, a leading dot, or a host that is a public suffix."""
    if host is None or host.startswith("."):
        return None
    if psl.is_public_suffix(host):
        return None
    return psl.registrable_domain(host)


def test_vectors_are_present():
    assert len(_vectors()) >= 70


@pytest.mark.parametrize("host,expected", _vectors())
def test_official_vectors(host, expected):
    assert _checked(host) == expected


def test_pinned_hash_is_enforced(monkeypatch, tmp_path):
    bad = tmp_path / "psl.dat"
    bad.write_bytes(open(psl.LIST_PATH, "rb").read() + b"\nexample.com\n")
    monkeypatch.setattr(psl, "LIST_PATH", str(bad))
    psl._rules.cache_clear()
    try:
        with pytest.raises(psl.PublicSuffixListError, match="pinned SHA-256"):
            psl.public_suffix("www.example.com")
    finally:
        psl._rules.cache_clear()


def test_missing_list_is_refused(monkeypatch, tmp_path):
    monkeypatch.setattr(psl, "LIST_PATH", str(tmp_path / "absent.dat"))
    psl._rules.cache_clear()
    try:
        with pytest.raises(psl.PublicSuffixListError, match="missing"):
            psl.public_suffix("www.example.com")
    finally:
        psl._rules.cache_clear()


@pytest.mark.parametrize("site,wildcard", [
    ("shop.example.co.il", "*.co.il"),            # the RV-02 examples, accepted before
    ("shop.example.com.pk", "*.com.pk"),
    ("bucket.s3.amazonaws.com", "*.s3.amazonaws.com"),
    ("app.example.co.uk", "*.co.uk"),
    ("me.github.io", "*.github.io"),
    ("site.blogspot.com", "*.blogspot.com"),
    ("www.example.com.sa", "*.com.sa"),
    ("a.b.kawasaki.jp", "*.kawasaki.jp"),          # a wildcard rule (*.kawasaki.jp)
    ("x.service.amazonaws.com", "*.amazonaws.com"),  # stricter than the list (EXTRA_SUFFIXES)
    ("blog.wordpress.com", "*.wordpress.com"),
    ("shop.example.com.ae", "*.com.ae"),
    ("shop.fastly.net", "*.fastly.net"),            # IR-01: suffixes below (global.ssl.fastly.net, ...)
    ("portal.windows.net", "*.windows.net"),
    ("www.platform.sh", "*.platform.sh"),
])
def test_wildcard_may_not_cover_a_public_suffix(site, wildcard):
    with pytest.raises(TargetError, match="must stay inside"):
        validate_scope([site, wildcard], site)


@pytest.mark.parametrize("site,wildcard", [
    ("shop.example.co.il", "*.example.co.il"),
    ("shop.example.com.pk", "*.example.com.pk"),
    ("www.example.com", "*.example.com"),
    ("app.example.co.uk", "*.example.co.uk"),
    ("me.github.io", "*.me.github.io"),
])
def test_wildcard_inside_own_domain_is_allowed(site, wildcard):
    assert validate_scope([site, wildcard], site) == [site, wildcard]


def test_wildcard_for_another_domain_is_refused():
    with pytest.raises(TargetError, match="must stay inside"):
        validate_scope(["www.example.com", "*.other.com"], "www.example.com")


@pytest.mark.parametrize("host,base", [
    ("www.example.com", "example.com"),
    ("a.b.example.co.il", "example.co.il"),
    ("x.y.s3.amazonaws.com", "y.s3.amazonaws.com"),
    ("blog.example.wordpress.com", "example.wordpress.com"),   # kept stricter than the list
    ("a.example.com.ae", "example.com.ae"),                    # kept stricter than the list
])
def test_registrable_domain(host, base):
    assert registrable_domain(host) == base


def test_run_refuses_a_scope_recorded_under_older_rules():
    """Review IR-08: an approval made when *.co.il was still accepted no longer lets a run start."""
    import types
    from datetime import datetime, timedelta, timezone

    from webcheck.browser_authorizations import _decide_run
    now = datetime(2027, 1, 15, tzinfo=timezone.utc)
    site = types.SimpleNamespace(id="w1", project_id="p1", url="https://shop.example.co.il/")

    def row(scope):
        return types.SimpleNamespace(id="a1", status="approved", origin="https://shop.example.co.il",
                                     scope=list(scope), third_party="block", project_id="p1",
                                     decided_at=now - timedelta(days=1), intrusive_allowed=False,
                                     expires_at=now + timedelta(days=5), requested_at=now)
    stale = _decide_run(site, [row(["shop.example.co.il", "*.co.il"])], "https://shop.example.co.il/", now)
    assert not stale.allowed and "no longer allowed" in stale.reason
    assert _decide_run(site, [row(["shop.example.co.il", "*.example.co.il"])], "https://shop.example.co.il/",
                       now).allowed


def test_run_is_refused_cleanly_when_the_list_is_missing(monkeypatch, tmp_path):
    """Review IR-13: a missing or changed list refuses the run (with a reason), it does not raise."""
    import types
    from datetime import datetime, timedelta, timezone

    from webcheck.browser_authorizations import _decide_run
    now = datetime(2027, 1, 15, tzinfo=timezone.utc)
    site = types.SimpleNamespace(id="w1", project_id="p1", url="https://shop.example.com/")
    row = types.SimpleNamespace(id="a1", status="approved", origin="https://shop.example.com",
                                scope=["shop.example.com", "*.cdn.example.com"], third_party="block", project_id="p1",
                                decided_at=now - timedelta(days=1), intrusive_allowed=False,
                                expires_at=now + timedelta(days=5), requested_at=now)
    monkeypatch.setattr(psl, "LIST_PATH", str(tmp_path / "absent.dat"))
    psl._rules.cache_clear()
    psl._parents.cache_clear()
    try:
        r = _decide_run(site, [row], "https://shop.example.com/", now)
        assert not r.allowed and "public suffix list could not be loaded" in r.reason
    finally:
        psl._rules.cache_clear()
        psl._parents.cache_clear()
