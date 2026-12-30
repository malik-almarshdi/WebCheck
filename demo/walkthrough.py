"""Drive the complete WebCheck demonstration against a running WebCheck and the synthetic demo app.

    python demo/walkthrough.py --webcheck http://127.0.0.1:5000 --demo http://127.0.0.1:8800 \
        --demo-password "$WEBCHECK_DEMO_PASSWORD" [--out demo-output]

Steps (each one is a real request; nothing is simulated):
 1. register a demo account (synthetic e-mail) and create a project;
 2. register the demo app as a website;
 3. store the demo sign-in in the credential vault (sealed by the server);
 4. save a test profile: browser, sign-in, restricted /admin, OpenAPI document, safe probes;
 5. start a scan and wait for it;
 6–7. print the results and evidence the scan produced;
 8. download the HTML and PDF reports;
 9. mark findings in review, "deploy a fix" in the demo app is up to you (see README), and retest.

Only loopback addresses are accepted for both URLs.
"""
from __future__ import annotations

import argparse
import os
import re
import secrets
import sys
import time
from urllib.parse import urlsplit

import requests


def _loopback(url: str) -> bool:
    return (urlsplit(url).hostname or "") in ("127.0.0.1", "localhost", "::1")


def _csrf(s: requests.Session, url: str) -> str:
    m = re.search(r'name="csrf_token" value="([^"]+)"', s.get(url, timeout=30).text)
    if not m:
        raise SystemExit(f"no CSRF token on {url}")
    return m.group(1)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--webcheck", default="http://127.0.0.1:5000")
    ap.add_argument("--demo", default="http://127.0.0.1:8800")
    ap.add_argument("--demo-password", default=os.environ.get("WEBCHECK_DEMO_PASSWORD"),
                    help="default: WEBCHECK_DEMO_PASSWORD (prefer it: arguments are visible in ps)")
    ap.add_argument("--out", default="demo-output")
    a = ap.parse_args(argv)
    if not (_loopback(a.webcheck) and _loopback(a.demo)):
        print("Both URLs must be loopback addresses.", file=sys.stderr)
        return 2
    if not a.demo_password:
        print("Pass --demo-password (printed by demo_app.py at start-up).", file=sys.stderr)
        return 2
    wc, s = a.webcheck.rstrip("/"), requests.Session()
    s.trust_env = False                    # never through a proxy: everything stays on loopback (review UI-05)
    s.headers["Origin"] = wc
    os.makedirs(a.out, exist_ok=True)
    email, password = f"demo-{secrets.token_hex(3)}@example.test", "Demo-" + secrets.token_urlsafe(12)

    def api(method, path, **kw):
        r = s.request(method, wc + path, timeout=60, **kw)
        if r.status_code >= 400:
            raise SystemExit(f"{method} {path} → {r.status_code}: {r.text[:300]}")
        return r.json()

    print("1. Registering a demo account and creating a project")
    r = s.post(wc + "/register", data={"csrf_token": _csrf(s, wc + "/register"), "email": email,
                                       "password": password, "password_confirm": password}, timeout=30)
    if r.status_code >= 400:
        raise SystemExit(f"registration failed: {r.status_code}")
    pid = api("POST", "/api/projects", json={"name": "Demo project"})["project"]["id"]
    print("2. Registering the demo website")
    wid = api("POST", "/api/websites", json={"url": a.demo.rstrip("/") + "/", "project_id": pid,
                                             "name": "Demo Shop"})["website"]["id"]
    print("3. Storing the demo sign-in in the vault")
    cid = api("POST", f"/api/projects/{pid}/credentials", json={
        "name": "Demo shopper", "kind": "form_login",
        "fields": {"username": "demo@example.test", "password": a.demo_password,
                   "login_url": a.demo.rstrip("/") + "/login", "success_selector": "#welcome"}})["credential"]["id"]
    print("4. Saving the test profile")
    api("PUT", f"/api/websites/{wid}/test-profile", json={
        "browser": True, "credential_id": cid, "login_url": a.demo.rstrip("/") + "/login",
        "restricted_paths": ["/admin"], "api_spec_url": a.demo.rstrip("/") + "/api/openapi.json",
        "security_probes": True})
    print("5. Starting the scan")
    sid = api("POST", f"/api/websites/{wid}/scan")["scan"]["id"]
    while True:
        scan = api("GET", f"/api/scan/{sid}")["scan"]
        if scan["status"] not in ("queued", "running"):
            break
        print(f"   {scan['progress'].get('percent', 0):>3}%  {scan['progress'].get('message', '')}")
        time.sleep(2)
    print(f"   scan {scan['status']}")
    res = scan.get("result") or {}
    print("6. Results")
    for c in res.get("checks", []):
        print(f"   {c['status']:8} {c.get('automation', ''):9} {c['name']}  — {c['summary'][:70]}")
    print("   severity:", res.get("summary", {}).get("severity_counts"))
    print("   browser:", (res.get("extended") or {}).get("browser", {}).get("reason") or "ran")
    print("7. Evidence")
    for e in api("GET", f"/api/scan/{sid}/evidence")["evidence"]:
        print(f"   {e['kind']:10} {e['name']}  ({e['size_bytes']} bytes, sha256 {e['sha256'][:12]}…)")
    print("8. Reports")
    for name, path in (("report.html", f"/scans/{sid}/report"), ("report.pdf", f"/api/scan/{sid}/report.pdf")):
        r = s.get(wc + path, timeout=120)
        r.raise_for_status()
        with open(os.path.join(a.out, name), "wb") as f:
            f.write(r.content)
        print(f"   saved {os.path.join(a.out, name)}")
    print(f"9. Review and retest: open {wc}/websites/{wid} (signed in as {email}),")
    print("   mark findings, fix them in the demo app, then press Retest.")
    fd = os.open(os.path.join(a.out, "account.txt"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"{email}\n{password}\n{wc}/websites/{wid}\n")
    return 0 if scan["status"] == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
