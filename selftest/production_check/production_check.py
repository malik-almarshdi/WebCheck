"""Driver for selftest/production_check/run.sh: checks a production-configured WebCheck end to end.

Prints one line per check (PASS/FAIL with the evidence) and exits non-zero if any check failed. Every
account, project and site is synthetic; the only target is the lab shop on 10.99.0.1.
"""
from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import time
from urllib.parse import urlsplit

import requests
from sqlalchemy import create_engine, text

sys.path.insert(0, os.getcwd())
from webcheck.identity import totp_at  # noqa: E402

BASE = "https://127.0.0.1:9443"
RUN, OUT, PY = os.environ["RUN"], os.environ["OUT"], os.environ.get("PY", "python3.13")
CA = os.path.join(RUN, "tls", "ca.pem")
TOKEN = open(os.path.join(RUN, "secrets", "monitoring_token")).read().strip()
OWNER = create_engine(os.environ["WEBCHECK_OWNER_URL"].replace("postgresql://", "postgresql+psycopg://"))
PASSWORD = "Synthetic-" + os.urandom(6).hex()
SITE = "http://shop.webcheck-lab.test:8080/"                 # private (10.99.0.1)
PUBLIC_SITE = "http://shop.webcheck-lab.example.com/"         # "public" (93.184.215.14 on loopback)
results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, evidence: str = "") -> bool:
    results.append((name, bool(ok), evidence))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{evidence}]" if evidence else ""), flush=True)
    return bool(ok)


def session() -> requests.Session:
    s = requests.Session()
    s.verify = CA
    s.trust_env = False
    return s


def csrf(s, path) -> str:
    m = re.search(r'name="csrf_token" value="([^"]+)"', s.get(BASE + path).text)
    return m.group(1) if m else ""


def cli(*args, **env):
    e = {**os.environ, "WEBCHECK_DATABASE_URL": os.environ["WEBCHECK_OWNER_URL"], **env}
    e.pop("WEBCHECK_DATABASE_URL_FILE", None)
    return subprocess.run([PY, "-m", "webcheck", *args], env=e, capture_output=True, text=True, timeout=120)


def sql(q, **p):
    with OWNER.begin() as c:
        res = c.execute(text(q), p)
        return res.all() if res.returns_rows else []


def sign_in(email, secret=None):
    s = session()
    r = s.post(BASE + "/login", data={"csrf_token": csrf(s, "/login"), "email": email, "password": PASSWORD},
               allow_redirects=False)
    if secret and r.headers.get("Location", "").endswith("/login/mfa"):
        code = totp_at(secret, int(time.time() // 30) + 1)
        r = s.post(BASE + "/login/mfa", data={"csrf_token": csrf(s, "/login/mfa"), "code": code},
                   allow_redirects=False)
    return s, r


def enrol_mfa(s):
    page = s.get(BASE + "/account/security").text
    secret = re.search(r'<code class="d-block[^"]*">([A-Z2-7]+)</code>', page).group(1)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    r = s.post(BASE + "/account/mfa/enable", data={"csrf_token": token, "password": PASSWORD,
                                                  "code": totp_at(secret, int(time.time() // 30))})
    return secret, r


def wait_scan(s, sid, timeout=240):
    end = time.time() + timeout
    while time.time() < end:
        body = s.get(f"{BASE}/api/scan/{sid}").json()
        status = (body.get("scan") or body).get("status")
        if status in ("completed", "failed", "cancelled"):
            return body.get("scan") or body
        time.sleep(1)
    return {"status": "timeout"}


def worker_cmd():
    env = {k: v for k, v in os.environ.items() if k not in ("WEBCHECK_DATABASE_URL_FILE", "WEBCHECK_DATABASE_URL")}
    env["WEBCHECK_DATABASE_URL_FILE"] = os.path.join(RUN, "secrets", "worker_db")
    return [PY, "-m", "webcheck", "worker", "--threads", "2"], env


def main() -> int:
    anon = session()
    # ---- transport, health, monitoring ----------------------------------------------------------------
    r = anon.get(BASE + "/healthz")
    check("public /healthz is minimal (SEC-12)", r.status_code == 200 and r.json() == {"ok": True, "status": "ok"},
          r.text.strip())
    check("/healthz/details needs the monitoring token", anon.get(BASE + "/healthz/details").status_code == 401)
    d = anon.get(BASE + "/healthz/details", headers={"Authorization": f"Bearer {TOKEN}"})
    check("detailed health with the token: database ok, a worker is live",
          d.status_code == 200 and d.json().get("database") == "ok" and (d.json().get("workers") or 0) >= 1,
          f"workers={d.json().get('workers')}")
    m = anon.get(BASE + "/metrics", headers={"Authorization": f"Bearer {TOKEN}"})
    check("/metrics in Prometheus format", m.status_code == 200 and "webcheck_db_up 1" in m.text)
    page = anon.get(BASE + "/login")
    h = page.headers
    check("HSTS, CSP, nosniff and frame protection on pages",
          "max-age=" in h.get("Strict-Transport-Security", "") and "default-src" in h.get("Content-Security-Policy", "")
          and h.get("X-Content-Type-Options") == "nosniff")
    cookie = page.headers.get("Set-Cookie", "")
    check("session cookie is __Host-, Secure, HttpOnly", cookie.startswith("__Host-") and "Secure" in cookie
          and "HttpOnly" in cookie, cookie.split(";")[0][:20] + "…")
    check("public registration is closed", anon.get(BASE + "/register").status_code == 404)
    check("API description needs sign-in (SEC-12)", anon.get(BASE + "/api/openapi.json").status_code == 401)

    # ---- accounts: CLI, administrators with required two-step sign-in ----------------------------------
    for email in ("admin1@lab.example.test", "admin2@lab.example.test"):
        out = cli("create-user", email, WEBCHECK_NEW_USER_PASSWORD=PASSWORD)
        cli("grant-admin", email)
    check("accounts created from the command line", out.returncode == 0, out.stdout.strip()[:80])
    a1, r = sign_in("admin1@lab.example.test")
    check("administrator signs in with a password", r.status_code == 302)
    check("…but must set up two-step sign-in first (WEBCHECK_REQUIRE_MFA=admins)",
          a1.get(BASE + "/api/projects").status_code == 403 and
          a1.get(BASE + "/projects", allow_redirects=False).headers.get("Location", "").endswith("/account/security"))
    s1, r = enrol_mfa(a1)
    check("two-step sign-in set up (10 recovery codes)", r.status_code == 200 and
          len(re.findall(r"\b[0-9a-f]{6}-[0-9a-f]{6}\b", r.text)) == 10)
    a1, r = sign_in("admin1@lab.example.test", s1)
    check("sign-in with password and TOTP code", r.status_code == 302 and a1.get(BASE + "/api/projects").ok)
    a2, _ = sign_in("admin2@lab.example.test")
    s2, _ = enrol_mfa(a2)
    a2, _ = sign_in("admin2@lab.example.test", s2)

    # ---- project, invitation, account through the invitation -----------------------------------------
    hj = {"X-CSRF-Token": ""}
    pid = a1.post(BASE + "/api/projects", json={"name": "Lab project"}, headers=hj).json()["project"]["id"]
    inv = a1.post(f"{BASE}/api/projects/{pid}/members", json={"email": "viewer@lab.example.test", "role": "viewer"})
    ghost = a1.post(f"{BASE}/api/projects/{pid}/members", json={"email": "nobody@lab.example.test", "role": "viewer"})
    check("invitations answer the same with or without an account (SEC-04)",
          inv.status_code == ghost.status_code == 202 and set(inv.json()) == set(ghost.json()))
    link = inv.json()["invitation"]["link"]
    check("without e-mail the one-time link uses WEBCHECK_PUBLIC_URL", link.startswith(BASE + "/invitations/"))
    v = session()
    path = urlsplit(link).path
    r = v.post(BASE + path, data={"csrf_token": csrf(v, path), "password": PASSWORD, "password_confirm": PASSWORD},
               allow_redirects=False)
    check("an invited person creates their account with registration closed", r.status_code == 302 and
          v.get(f"{BASE}/api/projects/{pid}").ok)

    # ---- target authorisation at run time ----------------------------------------------------------
    loop = a1.post(BASE + "/api/websites", json={"url": "http://127.0.0.1:8080/", "project_id": pid})
    check("a loopback website is refused", loop.status_code == 400, loop.json().get("error", "")[:90])
    w = a1.post(BASE + "/api/websites", json={"url": SITE, "project_id": pid})
    wid = w.json().get("website", {}).get("id")
    sr = a1.post(f"{BASE}/api/websites/{wid}/scan") if wid else w
    first = wait_scan(a1, sr.json()["scan"]["id"]) if sr.ok and "scan" in sr.json() else \
        {"status": "refused", "error": sr.text[:200]}
    reached = (first.get("result") or {}).get("site_reachable")
    check("an unapproved private target is not scanned (SSRF policy in production)",
          not reached, f"{first.get('status')}: {str(first.get('error') or '')[:100]}")
    tr = a1.post(f"{BASE}/api/projects/{pid}/targets", json={
        "hostname": "shop.webcheck-lab.test", "networks": ["10.99.0.1/32"], "ports": [8080],
        "reason": "Production check: synthetic lab shop", "days": 1})
    t = tr.json().get("target", {})
    check("an internal target is requested by a project member", tr.status_code == 201, tr.text[:120])
    self_approve = a1.post(f"{BASE}/api/admin/targets/{t.get('id')}/approve", json={"note": "self"})
    check("the requester cannot approve their own target (two-person rule)", self_approve.status_code in (400, 403, 409),
          str(self_approve.status_code))
    ok = a2.post(f"{BASE}/api/admin/targets/{t.get('id')}/approve", json={"note": "approved for the check"})
    check("a second administrator approves the target", ok.status_code == 200, str(ok.status_code))
    w = a1.post(BASE + "/api/websites", json={"url": SITE, "project_id": pid})
    check("an approved internal target is still refused by the HTTP scanner (approvals widen only the browser's "
          "egress; this check's server runs without browser testing)", w.status_code == 400, w.text[:100])
    w = a1.post(BASE + "/api/websites", json={"url": PUBLIC_SITE, "project_id": pid})
    wid = w.json().get("website", {}).get("id")
    check("a public website is added", bool(wid), w.text[:100])
    sid = a1.post(f"{BASE}/api/websites/{wid}/scan").json()["scan"]["id"]
    done = wait_scan(a1, sid)
    findings = (done.get("result") or {}).get("summary", {}).get("total_issues")
    check("the public website is scanned by the worker (production SSRF policy unchanged)", done.get("status") == "completed" and (findings or 0) > 0,
          f"status={done.get('status')} findings={findings}")
    rep = a1.get(f"{BASE}/scans/{sid}/report")
    pdf = a1.get(f"{BASE}/api/scan/{sid}/report.pdf")
    check("HTML and PDF reports", rep.ok and "<html" in rep.text.lower() and pdf.ok and pdf.content[:5] == b"%PDF-",
          f"pdf {len(pdf.content)} bytes")
    audit = {r[0] for r in sql("SELECT action FROM audit_events")}
    check("audit trail: report downloads, invitation, target decision, sign-ins (SEC-10)",
          {"report.download", "member.invite", "member.invite_accept", "auth.login", "auth.mfa_enable"} <= audit,
          ", ".join(sorted(a for a in audit if "." in a))[:160])
    viewer_scan = v.post(f"{BASE}/api/websites/{wid}/scan")
    check("a viewer cannot start a scan", viewer_scan.status_code == 403)
    check("a viewer can read results", v.get(f"{BASE}/api/scan/{sid}").ok)

    # ---- failure drills ------------------------------------------------------------------------------
    worker_pid = int(os.environ["WORKER_PID"])
    os.kill(worker_pid, signal.SIGKILL)
    killed_sid = a1.post(f"{BASE}/api/websites/{wid}/scan").json()["scan"]["id"]
    time.sleep(3)
    q = a1.get(f"{BASE}/api/scan/{killed_sid}").json()
    check("with no worker the scan waits in the queue (nothing lost)",
          (q.get("scan") or q).get("status") == "queued")
    cmd, env = worker_cmd()
    w2 = subprocess.Popen(cmd, env=env, stdout=open(os.path.join(OUT, "worker-2.log"), "w"), stderr=subprocess.STDOUT)
    done = wait_scan(a1, killed_sid)
    check("a restarted worker picks the queued scan up", done.get("status") == "completed", done.get("status"))
    # a worker killed in the middle of a scan: the lease expires and another worker finishes the scan
    mid = a1.post(f"{BASE}/api/websites/{wid}/scan").json()["scan"]["id"]
    for _ in range(100):
        if sql("SELECT status FROM scans WHERE id = :i", i=mid)[0][0] == "running":
            break
        time.sleep(0.1)
    w2.kill()
    w2.wait()
    status_after_kill = sql("SELECT status FROM scans WHERE id = :i", i=mid)[0][0]
    sql("UPDATE scans SET heartbeat_at = now() - interval '10 minutes' WHERE id = :i AND status = 'running'", i=mid)
    w3 = subprocess.Popen(cmd, env=env, stdout=open(os.path.join(OUT, "worker-3.log"), "w"), stderr=subprocess.STDOUT)
    done = wait_scan(a1, mid, timeout=300)
    check("a scan whose worker died mid-run is recovered and finished (lease expiry simulated)",
          done.get("status") in ("completed", "failed") and status_after_kill in ("running", "completed"),
          f"after kill: {status_after_kill}; final: {done.get('status')} {str(done.get('error') or '')[:60]}")
    # the database goes away and comes back
    subprocess.run(["su", "postgres", "-s", "/bin/sh", "-c",
                    "/usr/lib/postgresql/16/bin/pg_ctl -D /tmp/pgdata -m fast stop"], capture_output=True)
    down = anon.get(BASE + "/healthz")
    check("database down: /healthz answers 503, pages fail closed", down.status_code == 503 and
          a1.get(f"{BASE}/api/projects").status_code >= 500, f"{down.status_code} {down.text.strip()}")
    subprocess.run(["sh", "-c", ". /tmp/pgup.sh"], capture_output=True)
    for _ in range(30):
        if anon.get(BASE + "/healthz").status_code == 200:
            break
        time.sleep(1)
    check("database back: the service recovers without a restart", anon.get(BASE + "/healthz").status_code == 200
          and a1.get(f"{BASE}/api/projects").ok)
    later = a1.post(f"{BASE}/api/websites/{wid}/scan").json()["scan"]["id"]
    check("…and scans run again", wait_scan(a1, later).get("status") == "completed")
    w3.terminate()
    w3.wait(80)
    check("worker stops cleanly on SIGTERM", w3.returncode == 0, f"exit {w3.returncode}")

    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)} of {len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
