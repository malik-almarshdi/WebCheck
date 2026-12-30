"""QA phase: an HTTPS test lab without weakening certificate checks.

WebCheck's self-test ran over plain HTTP, so every scan of it correctly reported "Site not served over HTTPS" and
"Password field on a page without HTTPS". The fix is a lab that really serves HTTPS with its own CA, not a scanner
that treats local HTTP as safe: WEBCHECK_EXTRA_CA_FILE adds one trust anchor; verification is never turned off.
"""
import pytest

from config import ConfigError, load_settings
from scanner import pinned_connection
from scanner.http_client import SafeHttpClient
from tests._tls import make_lab_ca, serve_https


@pytest.fixture()
def lab(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBCHECK_DEV_ALLOW_HOSTS", "127.0.0.1")
    paths = make_lab_ca(str(tmp_path))
    srv, url = serve_https(paths)
    pinned_connection.reset_trust_context()
    yield paths, url
    srv.shutdown()
    pinned_connection.reset_trust_context()


def test_lab_certificate_is_refused_without_the_extra_ca(lab, monkeypatch):
    _, url = lab
    monkeypatch.delenv("WEBCHECK_EXTRA_CA_FILE", raising=False)
    res = SafeHttpClient().fetch(url + "/")
    assert res.status_code is None and res.error_kind == "ssl"


def test_extra_ca_is_trusted_and_checks_stay_on(lab, monkeypatch, tmp_path):
    paths, url = lab
    monkeypatch.setenv("WEBCHECK_EXTRA_CA_FILE", paths["ca"])
    res = SafeHttpClient().fetch(url + "/")
    assert res.status_code == 200 and b"TLS lab page" in res.body
    # a certificate from another CA is still refused: the extra CA adds trust, it does not disable checking
    (tmp_path / "other").mkdir()
    other = make_lab_ca(str(tmp_path / "other"))
    srv2, url2 = serve_https(other)
    try:
        assert SafeHttpClient().fetch(url2 + "/").error_kind == "ssl"
    finally:
        srv2.shutdown()


def test_certificate_expiry_probe_uses_the_same_trust(lab, monkeypatch):
    from scanner.security_extra import _certificate_days_left
    paths, url = lab
    port = int(url.rsplit(":", 1)[1])
    monkeypatch.setenv("WEBCHECK_EXTRA_CA_FILE", paths["ca"])
    assert _certificate_days_left("127.0.0.1", port, None) in (1, 2)


def test_https_target_has_no_transport_findings(lab, monkeypatch):
    """The checks that failed on the HTTP lab pass on the HTTPS lab, for the right reason."""
    from scanner import ScanOptions, run_scan
    paths, url = lab
    monkeypatch.setenv("WEBCHECK_EXTRA_CA_FILE", paths["ca"])
    result = run_scan(url + "/", ScanOptions(max_pages=1, max_depth=0))
    checks = {c["check_id"]: c for c in result["checks"]}
    assert checks["https"]["status"] == "passed", checks["https"]
    assert not [f for f in result["findings"] if f["issue_type"] == "Site not served over HTTPS"]


def test_config_validates_tls_settings(tmp_path):
    paths = make_lab_ca(str(tmp_path))
    s = load_settings({"WEBCHECK_EXTRA_CA_FILE": paths["ca"], "WEBCHECK_TLS_CERT": paths["cert"],
                       "WEBCHECK_TLS_KEY": paths["key"], "WEBCHECK_SECURE_COOKIES": "1"})
    assert (s.extra_ca_file, s.tls_cert, s.tls_key) == (paths["ca"], paths["cert"], paths["key"])
    assert any("WEBCHECK_EXTRA_CA_FILE" in w for w in s.warnings)
    bad = tmp_path / "bad.pem"
    bad.write_text("not a certificate")
    with pytest.raises(ConfigError):
        load_settings({"WEBCHECK_EXTRA_CA_FILE": str(bad)})
    with pytest.raises(ConfigError):
        load_settings({"WEBCHECK_TLS_CERT": paths["cert"]})                 # a certificate without its key
    with pytest.raises(ConfigError):
        load_settings({"WEBCHECK_TLS_CERT": paths["cert"], "WEBCHECK_TLS_KEY": str(tmp_path / "missing.key")})
    warn = load_settings({"WEBCHECK_TLS_CERT": paths["cert"], "WEBCHECK_TLS_KEY": paths["key"]})
    assert any("WEBCHECK_SECURE_COOKIES" in w for w in warn.warnings)
