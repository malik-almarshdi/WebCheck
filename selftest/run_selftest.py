"""WebCheck tests WebCheck: drive a running local instance through its own API and scan itself.

    python selftest/run_selftest.py --out selftest-output [--round 1]

Needs (all on loopback, synthetic data): WebCheck at http://127.0.0.1:5000 with a scan worker
(WEBCHECK_BROWSER_TESTING=local, WEBCHECK_DEV_ALLOW_HOSTS=127.0.0.1), the benchmark shop at :8801 (every defect)
and its fixed twin at :8802 (WEBCHECK_DEMO_FIXES=all), WEBCHECK_DEMO_PASSWORD for the shop's synthetic sign-in,
and WEBCHECK_OWNER_DATABASE_URL to make the synthetic owner a platform administrator (CLI, as in production).

What it does:
1. Synthetic accounts: owner (platform administrator), admin, tester, viewer, and an outsider with a project of
   their own (the "other tenant").
2. Registers WebCheck's own UI (once per role, each with that role's login) and its read-only API (OpenAPI document
   at /api/openapi.json, with a session cookie of the tester and of the viewer) as authorised websites of the
   project "WebCheck self-test", plus both benchmark shops. Each UI profile lists the pages that role must NOT
   reach (other tenant, administration, audit), so WebCheck's access-control check tests WebCheck's boundaries.
3. Scans everything with WebCheck and saves the results, evidence lists, HTML and PDF reports.
4. A few checks WebCheck's scanner does not do by design (they need data-changing requests), run by this script
   and labelled as such: sign-in rate limiting, cross-site request rejection, SSRF refusals, role escalation and
   tenant isolation through the API.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import time

import requests

WC = os.environ.get("WEBCHECK_SELFTEST_URL", "http://127.0.0.1:5000").rstrip("/")
CA = os.environ.get("WEBCHECK_SELFTEST_CA") or True        # the lab CA when WebCheck serves HTTPS (QA phase)
COOKIE = "__Host-session" if WC.startswith("https://") else "session"


def _session():
    s = requests.Session()
    s.trust_env = False
    s.verify = CA
    return s
VULN, FIXED = "http://127.0.0.1:8801", "http://127.0.0.1:8802"
PW = "Selftest-" + secrets.token_urlsafe(10)
# one start page per role: four website records of one instance need four addresses (a query string such as
# "?as=viewer" made two URLs of one page, which WebCheck rightly reported as duplicate titles in round 1)
START = {"owner": "/", "admin": "/overview", "tester": "/websites", "viewer": "/projects"}


class Client:
    def __init__(self, email):
        self.email, self.s = email, _session()
        self.s.headers["Origin"] = WC

    def csrf(self, path):
        m = re.search(r'name="csrf_token" value="([^"]+)"', self.s.get(WC + path, timeout=30).text)
        return m.group(1) if m else ""

    def register(self):
        self.s.post(WC + "/register", data={"csrf_token": self.csrf("/register"), "email": self.email,
                                             "password": PW, "password_confirm": PW}, timeout=30)
        if self.s.get(WC + "/api/projects", timeout=30).status_code != 200:
            self.login()
        return self

    def login(self):
        self.s.post(WC + "/login", data={"csrf_token": self.csrf("/login"), "email": self.email, "password": PW},
                    timeout=30)
        self.cookie_before = self.s.cookies.get(COOKIE)
        return self

    def api(self, method, path, expect=None, **kw):
        r = self.s.request(method, WC + path, timeout=60, **kw)
        if expect is not None and r.status_code not in (expect if isinstance(expect, tuple) else (expect,)):
            raise SystemExit(f"{self.email} {method} {path} → {r.status_code}: {r.text[:300]}")
        try:
            return r.status_code, r.json()
        except ValueError:
            return r.status_code, {}


def wait(client, sid, label):
    while True:
        _, d = client.api("GET", f"/api/scan/{sid}")
        st = d["scan"]["status"]
        if st not in ("queued", "running"):
            print(f"   {label}: {st}", flush=True)
            return d["scan"]
        time.sleep(3)


def script_checks(c, outsider, pid, qpid, qsite):
    """Checks run by this script (not by WebCheck's scanner): each needs data-changing or many requests."""
    out = []

    def rec(area, name, ok, detail):
        out.append({"source": "self-test script", "area": area, "check": name, "passed": bool(ok), "detail": detail})
    # rate limiting on sign-in (a throwaway address; the lockout is per address)
    victim = f"ratelimit-{secrets.token_hex(3)}@example.test"
    s = _session()
    codes = []
    for _ in range(14):
        tok = re.search(r'name="csrf_token" value="([^"]+)"', s.get(WC + "/login").text).group(1)
        codes.append(s.post(WC + "/login", data={"csrf_token": tok, "email": victim, "password": "wrong-pw-123"},
                            headers={"Origin": WC}, allow_redirects=False).status_code)
    rec("Authentication", "Sign-in attempts are limited", 429 in codes, f"status codes: {codes}")
    # cross-site request rejection (CSRF) on the JSON API and on forms
    r = c["tester"].s.post(WC + "/api/projects", json={"name": "x"}, headers={"Origin": "https://evil.example"})
    rec("CSRF", "Cross-origin JSON write refused", r.status_code in (400, 403), f"HTTP {r.status_code}")
    r = c["tester"].s.post(WC + f"/websites/{qsite}/scan", data={}, headers={"Origin": "https://evil.example"})
    rec("CSRF", "Cross-origin form post refused", r.status_code in (400, 403), f"HTTP {r.status_code}")
    r = c["tester"].s.post(WC + "/api/projects", data={"name": "x"})
    rec("CSRF", "Form-encoded body refused on the JSON API", r.status_code in (400, 415), f"HTTP {r.status_code}")
    # SSRF refusals (registration and ad-hoc scans)
    for url in ("http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/", "http://[::1]:5432/",
                "http://localhost.:22/", "file:///etc/passwd"):
        code, body = c["admin"].api("POST", "/api/websites", json={"url": url, "project_id": pid})
        rec("SSRF", f"Website {url} refused", code == 400, f"HTTP {code}: {body.get('error', '')[:120]}")
    code, body = c["tester"].api("POST", "/api/scan", json={"url": "http://169.254.169.254/"})
    rec("SSRF", "Ad-hoc scan of the metadata address refused", code == 400, f"HTTP {code}")
    # role escalation
    me = c["tester"]
    code, _ = me.api("PATCH", f"/api/projects/{pid}/members/{c['ids']['tester']}", json={"role": "owner"})
    rec("Authorization", "Tester cannot promote themselves", code == 403, f"HTTP {code}")
    code, _ = c["viewer"].api("PUT", f"/api/websites/{c['ids']['site_viewer']}/test-profile", json={"browser": True})
    rec("Authorization", "Viewer cannot change a test profile", code == 403, f"HTTP {code}")
    code, _ = c["tester"].api("POST", f"/api/projects/{pid}/credentials",
                              json={"name": "x", "kind": "bearer_token", "fields": {"token": "abcdefgh"}})
    rec("Authorization", "Tester cannot store credentials", code == 403, f"HTTP {code}")
    code, _ = c["admin"].api("POST", f"/api/admin/users/{c['ids']['viewer']}/deactivate")
    rec("Authorization", "A project admin is not a platform administrator", code == 403, f"HTTP {code}")
    # tenant isolation through the API
    for path in (f"/api/projects/{qpid}", f"/api/projects/{qpid}/members", f"/api/websites/{qsite}",
                 f"/api/projects/{qpid}/credentials"):
        code, _ = c["owner"].api("GET", path)
        rec("Tenant isolation", f"Owner of another project gets 404 for {path.split('/')[2]}…", code == 404,
            f"{path}: HTTP {code}")
    for path in (f"/api/projects/{qpid}", f"/api/websites/{qsite}", f"/projects/{qpid}"):
        code = c["admin"].s.get(WC + path, timeout=30, allow_redirects=False).status_code
        rec("Tenant isolation", f"A project admin (not a platform administrator) gets 404 for {path}", code == 404,
            f"HTTP {code}")
    code, _ = outsider.api("GET", f"/api/projects/{pid}")
    rec("Tenant isolation", "Outsider cannot see the self-test project", code == 404, f"HTTP {code}")
    code, _ = outsider.api("PATCH", f"/api/websites/{c['ids']['site_viewer']}", json={"name": "pwned"})
    rec("Tenant isolation", "Outsider cannot rename another project's website", code == 404, f"HTTP {code}")
    anon = _session()
    r = anon.get(WC + f"/api/projects/{pid}")
    rec("Authentication", "Anonymous API request refused", r.status_code in (401, 302), f"HTTP {r.status_code}")
    # input validation (server side)
    for body, what in (({"url": "", "project_id": pid}, "empty website address"),
                       ({"url": "not a url", "project_id": pid}, "malformed website address"),
                       ({"url": "https://example.com/" + "a" * 3000, "project_id": pid}, "over-long address")):
        code, b = c["admin"].api("POST", "/api/websites", json=body)
        rec("Input validation", f"Refuses an {what}", code == 400, f"HTTP {code}: {b.get('error', '')[:100]}")
    code, b = c["owner"].api("POST", "/api/projects", json={"name": "x" * 500})
    rec("Input validation", "Refuses an over-long project name", code == 400, f"HTTP {code}")
    code, b = c["owner"].api("PUT", f"/api/projects/{pid}/retention", json={"retention_days": 1})
    rec("Input validation", "Refuses a retention period below the minimum", code == 400, f"HTTP {code}")
    code, b = c["owner"].api("POST", "/api/projects", data="{not json", headers={"Content-Type": "application/json"})
    rec("Input validation", "Refuses a malformed JSON body", code == 400, f"HTTP {code}")
    # sensitive information in API answers
    leaks = []
    for path in ("/api/admin/users", f"/api/projects/{pid}/credentials", f"/api/projects/{pid}/members",
                 f"/api/projects/{pid}/audit", "/api/account/sessions", "/api/websites"):
        text = c["owner"].s.get(WC + path, timeout=30).text
        for pat in (r"\$scrypt\$|scrypt:|pbkdf2:|\$argon2", PW, "BEGIN PRIVATE KEY", r'"token"\s*:\s*"[^"]{8,}'):
            if re.search(pat, text):
                leaks.append(f"{path}: {pat[:20]}")
    rec("Sensitive data", "No password hashes, passwords, keys or tokens in API answers", not leaks,
        "; ".join(leaks) or "6 endpoints checked")
    # sign-out ends the session at once (server-side sessions)
    t = Client(c["viewer"].email).login()
    cookie = t.cookie_before

    def replay():
        r = requests.get(WC + "/api/projects", cookies={COOKIE: cookie}, timeout=30, allow_redirects=False,
                         verify=CA)
        return r.status_code
    before = replay()                                   # the very cookie, replayed on its own, works now …
    t.s.post(WC + "/logout", data={"csrf_token": t.csrf("/overview")}, timeout=30)
    after = replay()                                    # … and not after sign-out
    rec("Session", "A replayed session cookie works before sign-out", before == 200, f"HTTP {before}")
    rec("Session", "The same cookie is refused after sign-out", after in (401, 302), f"HTTP {after}")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="selftest-output")
    ap.add_argument("--round", default="1")
    a = ap.parse_args(argv)
    out = os.path.join(a.out, f"round{a.round}")
    os.makedirs(os.path.join(out, "results"), exist_ok=True)
    os.makedirs(os.path.join(out, "reports"), exist_ok=True)
    demo_pw = os.environ["WEBCHECK_DEMO_PASSWORD"]
    tag = secrets.token_hex(2)
    roles = ("owner", "admin", "tester", "viewer")
    print("1. synthetic accounts", flush=True)
    c = {r: Client(f"selftest-{r}-{tag}@example.test").register() for r in roles}
    outsider = Client(f"selftest-outsider-{tag}@example.test").register()
    subprocess.run([sys.executable, "-m", "webcheck", "grant-admin", c["owner"].email], check=True,
                   env={**os.environ, "WEBCHECK_DATABASE_URL": os.environ["WEBCHECK_OWNER_DATABASE_URL"]},
                   stdout=subprocess.DEVNULL)
    c["owner"].login()                                    # the new right is read at sign-in
    _, d = c["owner"].api("POST", "/api/projects", 201, json={"name": f"WebCheck self-test {tag}"})
    pid = d["project"]["id"]
    for r in ("admin", "tester", "viewer"):
        c["owner"].api("POST", f"/api/projects/{pid}/members", 201, json={"email": c[r].email, "role": r})
    _, members = c["owner"].api("GET", f"/api/projects/{pid}/members", 200)
    c["ids"] = {m["email"].split("-")[1]: m["user_id"] for m in members["members"]}
    # the other tenant: a project, website and scan of its own
    _, d = outsider.api("POST", "/api/projects", 201, json={"name": f"Other tenant {tag}"})
    qpid = d["project"]["id"]
    _, d = outsider.api("POST", "/api/websites", 201, json={"url": FIXED + "/?tenant=other", "project_id": qpid,
                                                             "name": "Other tenant site"})
    qsite = d["website"]["id"]
    _, d = outsider.api("POST", f"/api/websites/{qsite}/scan", 202)
    qscan = wait(outsider, d["scan"]["id"], "other tenant's scan")["id"]

    print("2. targets, logins and test profiles", flush=True)
    owner = c["owner"]

    def cred(name, kind, fields):
        return owner.api("POST", f"/api/projects/{pid}/credentials", 201,
                         json={"name": name, "kind": kind, "fields": fields})[1]["credential"]["id"]

    def site(name, url, profile):
        _, d = owner.api("POST", "/api/websites", 201, json={"url": url, "project_id": pid, "name": name})
        wid = d["website"]["id"]
        code, body = owner.api("PUT", f"/api/websites/{wid}/test-profile", json=profile)
        if code != 200:
            raise SystemExit(f"profile for {name}: {code} {body}")
        return wid

    other_pages = [f"/projects/{qpid}", f"/websites/{qsite}", f"/scans/{qscan}/report",
                   f"/api/projects/{qpid}", f"/api/websites/{qsite}", f"/api/scan/{qscan}"]
    restricted = {
        "viewer": ["/admin", "/api/admin/users", f"/api/projects/{pid}/audit", f"/api/projects/{pid}/credentials",
                   *other_pages],
        "tester": ["/admin", "/api/admin/users", f"/api/projects/{pid}/audit", *other_pages],
        "admin": ["/admin", "/api/admin/users", "/api/admin/audit", *other_pages],
        "owner": other_pages,
    }
    sites = {}
    for r in roles:
        cid = cred(f"WebCheck {r} login", "form_login", {"username": c[r].email, "password": PW,
                                                          "login_url": WC + "/login"})
        sites[f"ui_{r}"] = site(f"WebCheck UI as {r}", WC + START[r], {
            "browser": True, "security_probes": True, "credential_id": cid, "login_url": WC + "/login",
            "restricted_paths": restricted[r][:20]})
    c["ids"]["site_viewer"] = sites["ui_viewer"]
    api_creds = {}
    for r in ("tester", "viewer"):
        api_client = Client(c[r].email).login()           # a session of its own for the API engine
        cookie = api_client.s.cookies.get(COOKIE)
        api_creds[r] = cred(f"WebCheck {r} API session", "cookie", {"origin": WC, "name": COOKIE, "value": cookie})
        sites[f"api_{r}"] = site(f"WebCheck API as {r}", f"{WC}/api/openapi.json?as={r}", {
            "security_probes": False, "credential_id": api_creds[r], "api_spec_url": WC + "/api/openapi.json"})

    def first_evidence_id():
        _, ev = owner.api("GET", f"/api/scan/{results['shop_vulnerable']['scan_id']}/evidence", 200)
        return ev["evidence"][0]["id"] if ev.get("evidence") else 1
    targets = [("shop", "vulnerable", VULN), ("shop", "fixed", FIXED)]
    if os.environ.get("WEBCHECK_BLIND_URL"):
        targets.append(("blind", "app", os.environ["WEBCHECK_BLIND_URL"]))
    bench = {}
    for kind, label, base in targets:
        if kind == "shop":
            user, pw_, token = "demo@example.test", demo_pw, os.environ["WEBCHECK_DEMO_API_TOKEN"]
        else:
            user, pw_, token = (os.environ["WEBCHECK_BLIND_USER"], os.environ["BLIND_PASSWORD"],
                                os.environ["BLIND_API_TOKEN"])
        cid = cred(f"{kind} {label} login", "form_login", {"username": user, "password": pw_,
                                                            "login_url": base + "/login"})
        bench[f"{kind}_{label}"] = site(f"Benchmark {kind} ({label})", base + "/", {
            "browser": True, "security_probes": True, "credential_id": cid, "login_url": base + "/login",
            "restricted_paths": ["/admin"] if kind == "shop" else
            [p for p in os.environ.get("WEBCHECK_BLIND_RESTRICTED", "").split(",") if p],
            # the opt-in sign-in rate-limit probe on the blind benchmark (its ground truth lists a missing limit:
            # harness knowledge, said so in docs/SELFTEST.md); the accounts are ordinary customers
            "standard_account": True, **({"rate_limit_probe": True} if kind == "blind" else {})})
        tid = cred(f"{kind} {label} API token", "bearer_token", {"origin": base, "token": token})
        api_profile = {"security_probes": False, "credential_id": tid, "api_spec_url": base + "/api/openapi.json",
                       "standard_account": True}
        if kind == "blind":
            # as a tester would: one id of this account's own bookings, read from the API with its own token, so
            # requests by id start from a real object (QA phase; the API engine's own example, 1, does not exist)
            r = requests.get(base + "/api/bookings", headers={"Authorization": f"Bearer {token}"}, timeout=30,
                             proxies={"http": None, "https": None})
            own = r.json() if r.status_code == 200 else []
            own = own.get("bookings") or own.get("data") or [] if isinstance(own, dict) else own
            if own and isinstance(own[0], dict) and own[0].get("id") is not None:
                api_profile["api_examples"] = {"id": str(own[0]["id"])}
        bench[f"{kind}_api_{label}"] = site(f"Benchmark {kind} API ({label})", base + "/api/openapi.json", api_profile)

    if os.environ.get("WEBCHECK_JUICESHOP_URL"):         # OWASP Juice Shop, the independent benchmark
        js = os.environ["WEBCHECK_JUICESHOP_URL"].rstrip("/")
        jcid = cred("Juice Shop demo customer login", "form_login", {
            "username": os.environ.get("JUICESHOP_USER", "demo"), "password": os.environ.get("JUICESHOP_PASSWORD", "demo"),
            "login_url": js + "/#/login"})
        bench["juiceshop"] = site("OWASP Juice Shop (local)", js + "/", {
            "browser": True, "security_probes": True, "credential_id": jcid, "login_url": js + "/#/login",
            "standard_account": True,
            "restricted_paths": ["/#/administration", "/#/accounting"]})

    results = {}

    def run_scans(group, label):
        print(f"3{label}. scans: {', '.join(group)}", flush=True)
        started = {k: owner.api("POST", f"/api/websites/{w}/scan", 202)[1]["scan"]["id"] for k, w in group.items()}
        for k, sid in started.items():
            collect(k, sid, group[k])

    def collect(k, sid, wid):
        scan = wait(owner, sid, k)
        _, full = owner.api("GET", f"/api/scan/{sid}")
        res = full["scan"].get("result") or {}
        results[k] = {"scan_id": sid, "status": scan["status"], "website_id": wid}
        with open(os.path.join(out, "results", f"{k}.json"), "w", encoding="utf-8") as f:
            json.dump(res, f, indent=1)
        _, ev = owner.api("GET", f"/api/scan/{sid}/evidence")
        results[k]["evidence"] = [{k2: e[k2] for k2 in ("kind", "name", "size_bytes", "sha256")}
                                  for e in ev.get("evidence", [])]
        for name, path in (("html", f"/scans/{sid}/report"), ("pdf", f"/api/scan/{sid}/report.pdf")):
            r = owner.s.get(WC + path, timeout=180)
            with open(os.path.join(out, "reports", f"{k}.{name}"), "wb") as f:
                f.write(r.content)
            results[k][f"report_{name}"] = r.status_code

    # benchmark first, so WebCheck's own pages have scan results, reports and evidence to show when it crawls itself
    run_scans(bench, "a")
    ui = {k: v for k, v in sites.items() if k.startswith("ui_")}
    run_scans(ui, "b")
    for r in ("tester", "viewer"):                      # real ids of this project's scan with evidence (SR-05)
        owner.api("PUT", f"/api/websites/{sites[f'api_{r}']}/test-profile", 200, json={
            "security_probes": False, "credential_id": api_creds[r], "api_spec_url": WC + "/api/openapi.json",
            "api_examples": {"project_id": pid, "website_id": bench["shop_vulnerable"],
                             "scan_id": results["shop_vulnerable"]["scan_id"], "limit": "5",
                             "evidence_id": str(first_evidence_id())}})
    run_scans({k: v for k, v in sites.items() if k.startswith("api_")}, "c")
    print("4. script checks", flush=True)
    checks = script_checks(c, outsider, pid, qpid, qsite)
    summary = {"round": a.round, "project_id": pid, "other_tenant": {"project": qpid, "website": qsite,
                                                                      "scan": qscan},
               "accounts": {r: c[r].email for r in roles} | {"outsider": outsider.email},
               "scans": results, "script_checks": checks,
               "owner_login": {"email": c["owner"].email, "password_file": "owner.txt"}}
    with open(os.path.join(out, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1)
    fd = os.open(os.path.join(out, "owner.txt"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"{c['owner'].email}\n{PW}\n")
    failed = [x for x in checks if not x["passed"]]
    print(f"   script checks: {len(checks) - len(failed)}/{len(checks)} passed", flush=True)
    for x in failed:
        print(f"   FAILED {x['area']}: {x['check']} ({x['detail']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
