"""URL validation and SSRF protection."""
import pytest

from scanner.http_client import SafeHttpClient, RateLimiter
from scanner.url_safety import UnsafeURLError, is_public_ip, normalize_input_url, validate_url


@pytest.mark.parametrize("raw", ["", "   ", "not a url", "http://", "ftp://example.com", "file:///etc/passwd",
                                 "javascript:alert(1)", "http://exa mple.com", "http://user:pw@example.com/",
                                 "http://example.com:22/", "http://intranet/"])
def test_invalid_urls_rejected(raw):
    with pytest.raises(UnsafeURLError):
        validate_url(normalize_input_url(raw))


@pytest.mark.parametrize("url", [
    "http://localhost/", "http://LOCALHOST./", "http://127.0.0.2/", "http://[::1]/",
    "http://10.0.0.5/", "http://172.16.3.4/", "http://192.168.1.1/", "http://169.254.169.254/latest/meta-data/",
    "http://100.64.1.1/", "http://0.0.0.0/", "http://[fe80::1]/", "http://[::ffff:127.0.0.1]/",
    "http://2130706433/", "http://0x7f000001/", "http://printer.local/", "http://metadata.google.internal/",
])
def test_private_and_internal_destinations_blocked(url):
    with pytest.raises(UnsafeURLError):
        validate_url(url)


def test_public_ip_classification():
    assert is_public_ip("8.8.8.8")
    assert is_public_ip("2606:4700:4700::1111")
    for ip in ("127.0.0.1", "10.1.1.1", "192.168.0.1", "172.31.0.1", "169.254.1.1", "::1", "fc00::1",
               "224.0.0.1", "::ffff:10.0.0.1", "100.100.0.1", "0.0.0.0"):
        assert not is_public_ip(ip), ip


def test_scheme_added_when_missing():
    assert normalize_input_url("example.com") == "https://example.com"


def test_unresolvable_host_rejected():
    with pytest.raises(UnsafeURLError, match="resolve"):
        validate_url("https://this-domain-does-not-exist.invalid/")


def test_dev_allowlist_is_specific(site):
    # 127.0.0.1 is allowed for the tests, but "localhost" and other private hosts are still blocked
    validate_url(site + "/")
    with pytest.raises(UnsafeURLError):
        validate_url(site.replace("127.0.0.1", "localhost") + "/")


def test_redirect_to_private_address_is_revalidated_and_blocked(site):
    client = SafeHttpClient(rate_limiter=RateLimiter(0))
    res = client.fetch(site + "/to-metadata")
    assert res.error_kind == "blocked"
    assert "169.254.169.254" in res.final_url
    assert res.status_code is None  # the metadata endpoint was never contacted


def test_redirect_loop_is_stopped(site):
    client = SafeHttpClient(rate_limiter=RateLimiter(0))
    res = client.fetch(site + "/loop")
    assert res.error_kind == "too_many_redirects"


def test_only_get_and_head_allowed():
    with pytest.raises(ValueError):
        SafeHttpClient().fetch("https://example.com/", method="POST")


def test_rate_limiter_spaces_requests():
    import time
    rl = RateLimiter(0.05)
    t = time.perf_counter()
    for _ in range(5):
        rl.wait()
    assert time.perf_counter() - t >= 0.19
