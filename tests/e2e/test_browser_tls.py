"""QA phase: the isolated browser checks certificates against the lab CA it is given, and only that one.

Without the CA the page fails with a certificate error (nothing is ignored); with it the page loads. A CA that did
not sign the server's certificate does not help.
"""
import os

import pytest

from tests._tls import make_lab_ca, serve_https
from webcheck.browser.proxy import EgressPolicy
from webcheck.browser.runner import BrowserRunner

pytestmark = pytest.mark.e2e
_problem = BrowserRunner().available()
if _problem:
    if os.environ.get("WEBCHECK_E2E_REQUIRED") == "1":
        raise RuntimeError(f"isolated browser runs are required but unavailable: {_problem}")
    pytest.skip(f"isolated browser runs unavailable: {_problem}", allow_module_level=True)


def _run(url, ca_pem=None):
    job = {"pages": [url + "/"], "screenshots": False, "html": False}
    if ca_pem is not None:
        job["trusted_ca_pem"] = ca_pem
    port = int(url.rsplit(":", 1)[1])
    rr = BrowserRunner().run(job, EgressPolicy(scope=("127.0.0.1",), dev_loopback={"127.0.0.1": {port}},
                                               production=False))
    assert rr.ok, rr.stderr
    return rr.data


def test_browser_trusts_the_lab_ca_only_when_given(tmp_path):
    paths = make_lab_ca(str(tmp_path))
    (tmp_path / "other").mkdir()
    other = make_lab_ca(str(tmp_path / "other"))
    srv, url = serve_https(paths)
    try:
        refused = _run(url)["pages"][0]
        assert refused.get("status") is None and "CERT" in (refused.get("error") or ""), refused
        wrong = _run(url, open(other["ca"]).read())
        assert wrong["trusted_ca"] == "added" and wrong["pages"][0].get("status") is None, wrong["pages"][0]
        ok = _run(url, open(paths["ca"]).read())
        assert ok["trusted_ca"] == "added" and ok["pages"][0]["status"] == 200 and ok["pages"][0]["title"] == "TLS lab"
        assert _run(url, "not a certificate")["trusted_ca"].startswith("refused")
    finally:
        srv.shutdown()
