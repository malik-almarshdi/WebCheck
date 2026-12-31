"""Flask API, background jobs and PDF report."""
import io
import time

import pytest

from pypdf import PdfReader


def _wait(client, scan_id, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        data = client.get(f"/api/scan/{scan_id}").get_json()
        if data["scan"]["status"] not in ("queued", "running"):
            return data["scan"]
        time.sleep(0.2)
    raise AssertionError("scan did not finish")


def test_dashboard_renders(client):
    r = client.get("/")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    assert "WebCheck" in html and 'id="urlInput"' in html and "not a complete security audit" in html
    assert "Content-Security-Policy" in r.headers


def test_scan_starts_without_any_consent_field(client, site):
    """Regression: a plain {"url": ...} request starts a scan immediately (no ownership consent)."""
    r = client.post("/api/scan", json={"url": site + "/"})
    assert r.status_code == 202, r.get_json()
    scan = _wait(client, r.get_json()["scan"]["id"])
    assert scan["status"] == "completed"
    assert scan["result"]["summary"]["pages_scanned"] > 0


@pytest.mark.parametrize("consent_value", [False, None, "no", 0])
def test_consent_field_is_ignored_if_sent(client, site, consent_value):
    """Regression: old clients that still send a consent field (even false) are not blocked."""
    r = client.post("/api/scan", json={"url": site + "/", "consent": consent_value, "options": {"max_pages": 1}})
    assert r.status_code == 202
    _wait(client, r.get_json()["scan"]["id"])


def test_dashboard_has_no_ownership_checkbox(client):
    """Regression: the permission/ownership checkbox and its validation are gone from the UI."""
    html = client.get("/").get_data(as_text=True).lower()
    assert "consentcheck" not in html
    assert "i own this website" not in html
    assert 'type="checkbox" id="consent' not in html
    import os
    from pathlib import Path
    js = Path(os.path.dirname(__file__), "..", "static", "js", "app.js").read_text(encoding="utf-8").lower()
    assert "consent" not in js


def test_no_consent_requirement_anywhere_in_codebase():
    """Regression: no source, template, script or doc reintroduces a mandatory consent step."""
    import os
    root = os.path.join(os.path.dirname(__file__), "..")
    offenders = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in ("vendor", ".venv", "venv", "__pycache__", ".git", "tests")]
        for name in files:
            if name.endswith((".py", ".html", ".js", ".css", ".md")):
                with open(os.path.join(folder, name), encoding="utf-8") as fh:     # closed: no ResourceWarning
                    text = fh.read().lower()
                if "consent" in text or "i own this website" in text or "permission to scan" in text:
                    offenders.append(os.path.relpath(os.path.join(folder, name), root))
    # CHANGELOG.md may mention the removal as history. selftest/blind/blind_app.py is the
    # independently written benchmark target (kept unchanged); its cookie-banner "consent" cookie is
    # part of that site, not a step in WebCheck. Nothing else may mention consent.
    allowed = {"CHANGELOG.md", os.path.join("selftest", "blind", "blind_app.py")}
    assert [o for o in offenders if o not in allowed] == [], offenders


def test_security_still_enforced_without_consent(client):
    """Removing consent must not weaken SSRF protection."""
    for url in ("http://localhost/", "http://10.0.0.1/", "http://169.254.169.254/", "http://[64:ff9b::7f00:1]/"):
        r = client.post("/api/scan", json={"url": url})
        assert r.status_code == 400, url


def test_api_rejects_invalid_and_private_urls(client):
    for url in ("", "ftp://example.com", "http://localhost/", "http://10.0.0.1/", "http://169.254.169.254/",
                "https://no-such-host.invalid/"):
        r = client.post("/api/scan", json={"url": url})
        assert r.status_code == 400, url
        assert r.get_json()["ok"] is False


def test_unknown_scan_404(client):
    assert client.get("/api/scan/" + "0" * 32).status_code == 404
    assert client.get("/api/scan/not-an-id").status_code == 404


def test_full_scan_flow_and_pdf(client, site):
    r = client.post("/api/scan", json={"url": site + "/", "options": {"max_pages": 10}})
    assert r.status_code == 202
    scan_id = r.get_json()["scan"]["id"]

    scan = _wait(client, scan_id)
    assert scan["status"] == "completed"
    assert scan["progress"]["percent"] == 100
    res = scan["result"]
    assert res["summary"]["pages_scanned"] > 0
    assert any(f["issue_type"] == "Broken internal link" for f in res["findings"])

    recent = client.get("/api/scans").get_json()["scans"]
    assert recent and recent[0]["id"] == scan_id

    pdf = client.get(f"/api/scan/{scan_id}/report.pdf")
    assert pdf.status_code == 200
    assert pdf.mimetype == "application/pdf"
    assert "attachment" in pdf.headers["Content-Disposition"]
    assert pdf.data[:5] == b"%PDF-"
    text = "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf.data)).pages)
    for expected in ("Website Quality Report", "127.0.0.1", "Scan summary", "Statistics",
                     "Detected issues", "Recommendations", "Broken internal link", "Missing page title",
                     "not a complete security audit"):
        assert expected in text, expected


def test_scans_are_private_to_session(client, site):
    r = client.post("/api/scan", json={"url": site + "/", "options": {"max_pages": 1}})
    scan_id = r.get_json()["scan"]["id"]
    _wait(client, scan_id)
    other = client.application.test_client()  # same app, new cookie jar → different session
    assert other.get(f"/api/scan/{scan_id}").status_code == 404
    assert other.get(f"/api/scan/{scan_id}/report.pdf").status_code == 404


def test_one_active_scan_per_session(client, site):
    r1 = client.post("/api/scan", json={"url": site + "/"})
    r2 = client.post("/api/scan", json={"url": site + "/"})
    assert r1.status_code == 202
    assert r2.status_code == 429
    _wait(client, r1.get_json()["scan"]["id"])


def test_cancel_endpoint(client, site):
    r = client.post("/api/scan", json={"url": site + "/"})
    scan_id = r.get_json()["scan"]["id"]
    client.post(f"/api/scan/{scan_id}/cancel")
    scan = _wait(client, scan_id)
    assert scan["status"] in ("cancelled", "completed")


def test_pdf_for_unreachable_site(client):
    r = client.post("/api/scan", json={"url": "http://127.0.0.1:9/"})
    scan = _wait(client, r.get_json()["scan"]["id"])
    assert scan["status"] == "completed"
    assert scan["result"]["site_reachable"] is False
    pdf = client.get(f"/api/scan/{scan['id']}/report.pdf")
    assert pdf.status_code == 200 and pdf.data[:5] == b"%PDF-"
    text = "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf.data)).pages)
    assert "Connection failure" in text
