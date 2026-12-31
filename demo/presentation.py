"""Builds a clean presentation environment in a running local WebCheck (synthetic data only).

Started by demo/presentation.sh. It creates four accounts (owner, admin, tester, viewer), one project with
readable names, three websites on the local demo shop and its API, runs the scans, marks findings the way a
team would, and shows a fix and a retest: the "retest" shop is scanned with its planted defects, restarted as
the fixed build, and scanned again, so the comparison shows what was fixed. Everything is on loopback; no
real users, companies or credentials. The accounts and passwords go to OUT/accounts.txt (0600) only.
"""
from __future__ import annotations

import argparse
import os
import re
import secrets
import subprocess
import sys
import time
from urllib.parse import urlsplit

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))      # the repository root

ACCOUNTS = {"owner": "owner@northwind.example.test", "admin": "qa.lead@northwind.example.test",
            "tester": "tester@northwind.example.test", "viewer": "viewer@northwind.example.test"}
PROJECT = "Northwind Market (demonstration)"


def _loopback(url: str) -> bool:
    return (urlsplit(url).hostname or "") in ("127.0.0.1", "localhost", "::1")


class Client:
    def __init__(self, base: str, ca, email: str, password: str):
        self.base, self.email, self.password = base, email, password
        self.s = requests.Session()
        self.s.trust_env = False                     # never a proxy: everything stays on loopback
        self.s.verify = ca
        self.s.headers["Origin"] = base

    def _csrf(self, path):
        m = re.search(r'name="csrf_token" value="([^"]+)"', self.s.get(self.base + path, timeout=30).text)
        return m.group(1) if m else ""

    def register(self):
        self.s.post(self.base + "/register", data={"csrf_token": self._csrf("/register"), "email": self.email,
                                                   "password": self.password, "password_confirm": self.password},
                    timeout=30)
        return self.login()

    def login(self):
        self.s.post(self.base + "/login", data={"csrf_token": self._csrf("/login"), "email": self.email,
                                                "password": self.password}, timeout=30)
        if self.s.get(self.base + "/api/projects", timeout=30).status_code != 200:
            raise SystemExit(f"could not sign in as {self.email}")
        return self

    def api(self, method, path, **kw):
        r = self.s.request(method, self.base + path, timeout=120, **kw)
        if r.status_code >= 400:
            raise SystemExit(f"{method} {path} → {r.status_code}: {r.text[:300]}")
        return r.json()


def wait(c: Client, sid: str, label: str) -> dict:
    while True:
        scan = c.api("GET", f"/api/scan/{sid}")["scan"]
        if scan["status"] not in ("queued", "running"):
            print(f"   {label}: {scan['status']}", flush=True)
            return scan
        time.sleep(3)


def shop(port: int, fixed: bool, env: dict, ca=True) -> subprocess.Popen:
    e = {k: v for k, v in env.items() if k != "WEBCHECK_DEMO_FIXES"}
    if fixed:
        e["WEBCHECK_DEMO_FIXES"] = "all"
    tls = (e.get("WEBCHECK_DEMO_SHOP_TLS") or "").split(":")
    args = ["--tls-cert", tls[0], "--tls-key", tls[1]] if len(tls) == 2 and all(tls) else []
    p = subprocess.Popen([sys.executable, "demo/demo_app.py", "--port", str(port), *args], env=e,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    scheme = "https" if args else "http"
    for _ in range(40):
        try:
            requests.get(f"{scheme}://127.0.0.1:{port}/", timeout=2, verify=ca, proxies={"http": None, "https": None})
            return p
        except requests.RequestException:
            time.sleep(0.25)
    raise SystemExit(f"demo shop on port {port} did not start")


def _demo_databases_only() -> None:
    """The same rule as presentation.sh, repeated here so this script never writes to another database when run
    on its own (independent review FR-07): local, no query options, named webcheck_demo*."""
    from sqlalchemy.engine import make_url
    for key in ("WEBCHECK_DATABASE_URL", "WEBCHECK_OWNER_DATABASE_URL"):
        if not os.environ.get(key):
            raise SystemExit(f"{key} is not set; run demo/presentation.sh")
        u = make_url(os.environ[key])
        if u.query or (u.host or "localhost") not in ("127.0.0.1", "localhost", "::1") \
                or not (u.database or "").startswith("webcheck_demo"):
            raise SystemExit(f"{key}: only a local database named webcheck_demo* is accepted")


def main(argv=None) -> int:
    _demo_databases_only()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--webcheck", required=True)
    ap.add_argument("--ca", default=None, help="the lab CA when WebCheck serves HTTPS")
    ap.add_argument("--out", default="demo-presentation")
    ap.add_argument("--vulnerable", default="https://127.0.0.1:8811")
    ap.add_argument("--fixed", default="https://127.0.0.1:8812")
    ap.add_argument("--retest-port", type=int, default=8813)
    a = ap.parse_args(argv)
    for u in (a.webcheck, a.vulnerable, a.fixed):
        if not _loopback(u):
            raise SystemExit("every address must be a loopback address")
    wc = a.webcheck.rstrip("/")
    os.makedirs(a.out, exist_ok=True)
    ca = a.ca or True
    pw = {r: f"Northwind-{r}-" + secrets.token_urlsafe(9) for r in ACCOUNTS}
    demo_pw, token = os.environ["WEBCHECK_DEMO_PASSWORD"], os.environ["WEBCHECK_DEMO_API_TOKEN"]

    print("1. Accounts and roles", flush=True)
    c = {r: Client(wc, ca, e, pw[r]).register() for r, e in ACCOUNTS.items()}
    subprocess.run([sys.executable, "-m", "webcheck", "grant-admin", ACCOUNTS["owner"]], check=True,
                   env={**os.environ, "WEBCHECK_DATABASE_URL": os.environ["WEBCHECK_OWNER_DATABASE_URL"]},
                   stdout=subprocess.DEVNULL)
    owner = c["owner"].login()
    pid = owner.api("POST", "/api/projects", json={"name": PROJECT})["project"]["id"]
    for r in ("admin", "tester", "viewer"):
        owner.api("POST", f"/api/projects/{pid}/members", json={"email": ACCOUNTS[r], "role": r})

    print("2. Websites and test profiles", flush=True)
    env = dict(os.environ)
    retest_url = f"{'https' if env.get('WEBCHECK_DEMO_SHOP_TLS') else 'http'}://127.0.0.1:{a.retest_port}"
    retest_shop = shop(a.retest_port, fixed=False, env=env, ca=ca)
    sites = {}
    for key, name, base in (("rc", "Northwind shop – release candidate", a.vulnerable),
                            ("fixed", "Northwind shop – fixed build", a.fixed),
                            ("retest", "Northwind shop – fix and retest", retest_url)):
        wid = owner.api("POST", "/api/websites", json={"url": base + "/", "project_id": pid, "name": name})["website"]["id"]
        cid = owner.api("POST", f"/api/projects/{pid}/credentials", json={
            "name": f"{name} – shopper sign-in", "kind": "form_login",
            "fields": {"username": "demo@example.test", "password": demo_pw, "login_url": base + "/login",
                       "success_selector": "#welcome"}})["credential"]["id"]
        owner.api("PUT", f"/api/websites/{wid}/test-profile", json={
            "browser": True, "credential_id": cid, "login_url": base + "/login", "restricted_paths": ["/admin"],
            "security_probes": True, "standard_account": True})
        sites[key] = wid
    api_wid = owner.api("POST", "/api/websites", json={"url": a.vulnerable + "/api/openapi.json", "project_id": pid,
                                                       "name": "Northwind shop API – release candidate"})["website"]["id"]
    tid = owner.api("POST", f"/api/projects/{pid}/credentials", json={
        "name": "Northwind API token", "kind": "bearer_token",
        "fields": {"origin": a.vulnerable, "token": token}})["credential"]["id"]
    owner.api("PUT", f"/api/websites/{api_wid}/test-profile", json={
        "credential_id": tid, "api_spec_url": a.vulnerable + "/api/openapi.json", "security_probes": False})
    sites["api"] = api_wid

    print("3. Scans", flush=True)
    started = {k: owner.api("POST", f"/api/websites/{w}/scan")["scan"]["id"] for k, w in sites.items()}
    scans = {k: wait(owner, sid, k) for k, sid in started.items()}

    print("4. Review: findings marked as a team would", flush=True)
    rc = scans["rc"].get("result") or {}
    from webcheck.store import fingerprint                 # noqa: E402 - after the path is set
    marks = {"Missing Content-Security-Policy header": ("confirmed", "Planned for the next release."),
             "Missing Strict-Transport-Security header": ("accepted_risk",
                                                         "Demonstration only: a lab certificate on loopback."),
             "Input reflected without HTML encoding": ("confirmed", "Escaping fix assigned to the web team.")}
    done = set()
    for f in rc.get("findings", []):
        m = marks.get(f["issue_type"])
        if m and f["issue_type"] not in done:
            c["admin"].api("PUT", f"/api/websites/{sites['rc']}/reviews/{fingerprint(f)}",
                           json={"status": m[0], "note": m[1]})
            done.add(f["issue_type"])

    print("5. Fix and retest: the retest shop restarts as the fixed build", flush=True)
    retest_shop.terminate()
    retest_shop.wait(10)
    retest_shop = shop(a.retest_port, fixed=True, env=env, ca=ca)
    retest = wait(owner, owner.api("POST", f"/api/websites/{sites['retest']}/scan")["scan"]["id"], "retest")
    before = (scans["retest"].get("result") or {}).get("summary", {}).get("severity_counts")
    after = (retest.get("result") or {}).get("summary", {}).get("severity_counts")
    print(f"   before {before}\n   after  {after}", flush=True)

    print("6. Reports", flush=True)
    for key, scan in {**scans, "retest_after_fix": retest}.items():
        for ext, path in (("html", f"/scans/{scan['id']}/report"), ("pdf", f"/api/scan/{scan['id']}/report.pdf")):
            r = owner.s.get(wc + path, timeout=180)
            with open(os.path.join(a.out, f"report-{key}.{ext}"), "wb") as f:
                f.write(r.content)
    fd = os.open(os.path.join(a.out, "accounts.txt"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"WebCheck: {wc}\n")
        for r, e in ACCOUNTS.items():
            f.write(f"{r:7} {e}  {pw[r]}\n")
    print(f"Ready: open {wc} and sign in with an account from {a.out}/accounts.txt", flush=True)
    retest_shop.wait() if os.environ.get("KEEP_RUNNING") else retest_shop.terminate()
    return 0


if __name__ == "__main__":
    sys.exit(main())
