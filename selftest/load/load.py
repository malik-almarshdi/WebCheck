"""Load and concurrency driver for selftest/load/run.sh (docs/TESTING.md, "Load and concurrency").

Two measurements against WebCheck run as production on this machine:

  A. Interactive use THROUGH the production proxy (deploy/nginx/nginx.conf): signed-in users paced to a total
     rate below the proxy's per-address limit (20 requests/s; every request here comes from one address), on the
     page and API mix of normal use. Reported: latency percentiles, errors, and any 429 from the proxy.
  B. The web tier's capacity, straight to gunicorn (as the proxy forwards: X-Forwarded-Proto https from an allowed
     address), closed loop at rising concurrency. This is what many users from many addresses would reach; the
     per-address proxy limit is a control, not the capacity.

Then the proxy's limit itself is shown to hold (C): a burst above it from one address gets 429s, not errors.

Data: synthetic accounts, each with projects, signed in through the proxy. Scan-heavy histories are NOT seeded
(production egress refuses lab targets, by design); the heavy-report and large-API-specification cases are in the
test suite. Results are for this machine only (see the header of the results file).

Usage: load.py RUN_DIR OUT_DIR   (environment: WEBCHECK_OWNER_URL, PY)
"""
from __future__ import annotations

import json
import os
import platform
import random
import re
import statistics
import subprocess
import sys
import threading
import time

import requests

PROXY = "https://localhost:9444"
DIRECT = "http://127.0.0.1:8000"
RUN, OUT = sys.argv[1], sys.argv[2]
CA = os.path.join(RUN, "tls", "ca.pem")
PY = os.environ.get("PY", sys.executable)
PASSWORD = "Synthetic-" + os.urandom(6).hex()
USERS = 5                                   # the proxy's sign-in burst is 5 (10/min after it)
PHASE_SECONDS = float(os.environ.get("LOAD_SECONDS", "30"))
LEVELS = [int(x) for x in os.environ.get("LOAD_LEVELS", "1,4,8,16,32").split(",")]


def session() -> requests.Session:
    s = requests.Session()
    s.verify = CA
    s.trust_env = False
    return s


def cli(*args, **env):
    e = {**os.environ, "WEBCHECK_DATABASE_URL": os.environ["WEBCHECK_OWNER_URL"], **env}
    e.pop("WEBCHECK_DATABASE_URL_FILE", None)
    r = subprocess.run([PY, "-m", "webcheck", *args], env=e, capture_output=True, text=True, timeout=120)
    if r.returncode:
        raise SystemExit(f"{args}: {r.stderr}")
    return r


def sign_in(email: str) -> requests.Session:
    s = session()
    page = s.get(PROXY + "/login").text
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    r = s.post(PROXY + "/login", data={"csrf_token": token, "email": email, "password": PASSWORD},
               allow_redirects=False)
    if r.status_code != 302:
        raise SystemExit(f"sign-in failed for {email}: HTTP {r.status_code}")
    return s


def setup():
    users = []
    for i in range(USERS):
        email = f"load{i}@load.example.test"
        cli("create-user", email, WEBCHECK_NEW_USER_PASSWORD=PASSWORD)
        s = sign_in(email)
        hj = {"X-CSRF-Token": ""}          # the JSON API's custom-header CSRF check (as production_check.py)
        pids = []
        for j in range(3):
            r = s.post(PROXY + "/api/projects", json={"name": f"Load project {i}-{j}"}, headers=hj)
            if r.status_code != 201 and r.status_code != 200:
                raise SystemExit(f"creating a project failed: HTTP {r.status_code} {r.text[:200]}")
            pids.append(r.json()["project"]["id"])
        cookie = next(c for c in s.cookies if "session" in c.name)
        users.append({"session": s, "projects": pids, "cookie": f"{cookie.name}={cookie.value}"})
    return users


MIX = [  # (weight, path template): the pages and calls of normal use
    (3, "/overview"), (3, "/api/dashboard"), (2, "/api/projects"), (2, "/projects"),
    (2, "/api/projects/{pid}"), (1, "/projects/{pid}"), (1, "/api/projects/{pid}/members"),
    (2, "/api/scans"), (1, "/api/notifications"),
]
PATHS = [p for w, p in MIX for _ in range(w)]


def pick(user) -> str:
    return random.choice(PATHS).format(pid=random.choice(user["projects"]))


def pct(xs, q):
    if not xs:
        return None
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(q / 100 * len(xs)))] * 1000, 1)


def summary(lat, codes, seconds):
    n = sum(codes.values())
    ok = sum(v for k, v in codes.items() if 200 <= k < 400)
    return {"requests": n, "per_second": round(n / seconds, 1), "ok": ok,
            "errors_5xx": sum(v for k, v in codes.items() if k >= 500 or k == 0),
            "rate_limited_429": codes.get(429, 0), "other_4xx": sum(v for k, v in codes.items() if 400 <= k < 500 and k != 429),
            "p50_ms": pct(lat, 50), "p95_ms": pct(lat, 95), "p99_ms": pct(lat, 99),
            "max_ms": round(max(lat) * 1000, 1) if lat else None, "mean_ms": round(statistics.mean(lat) * 1000, 1) if lat else None,
            "codes": {str(k): v for k, v in sorted(codes.items())}}


def run_threads(n, seconds, work):
    lat, codes, lock = [], {}, threading.Lock()
    stop = time.monotonic() + seconds

    def loop(k):
        while time.monotonic() < stop:
            t0 = time.monotonic()
            try:
                code = work(k)
            except requests.RequestException:
                code = 0
            dt = time.monotonic() - t0
            if isinstance(code, tuple):            # (status, request time): pacing sleeps are not latency
                code, dt = code
            with lock:
                lat.append(dt)
                codes[code] = codes.get(code, 0) + 1
    ts = [threading.Thread(target=loop, args=(k,)) for k in range(n)]
    t0 = time.monotonic()
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return summary(lat, codes, time.monotonic() - t0)


def phase_a(users, rate_total=15.0):
    """10 virtual users (two per account), paced so the total stays at ~15 requests/s."""
    vus = 10
    interval = vus / rate_total

    def work(k):
        u = users[k % len(users)]
        t0 = time.monotonic()
        code = u["session"].get(PROXY + pick(u), allow_redirects=False, timeout=30).status_code
        took = time.monotonic() - t0
        left = interval - took
        if left > 0:
            time.sleep(random.uniform(0.5, 1.5) * left)    # think time around the target pace
        return code, took
    return run_threads(vus, PHASE_SECONDS, work)


def phase_b(users, concurrency):
    local = threading.local()

    def work(k):
        if not hasattr(local, "s"):
            local.s = requests.Session()
            local.s.trust_env = False
        u = users[k % len(users)]
        r = local.s.get(DIRECT + pick(u), allow_redirects=False, timeout=30,
                        headers={"Cookie": u["cookie"], "X-Forwarded-Proto": "https", "X-Forwarded-For": "127.0.0.1",
                                 "Host": "localhost:9444"})
        return r.status_code
    return run_threads(concurrency, PHASE_SECONDS, work)


def phase_c(users):
    """A burst well above the proxy's per-address limit: it must answer 429, not fail."""
    u = users[0]

    def work(k):
        return u["session"].get(PROXY + "/api/projects", allow_redirects=False, timeout=30).status_code
    return run_threads(16, 10, work)


def main():
    host = {"machine": platform.machine(), "cpus": os.cpu_count(), "python": platform.python_version(),
            "memory_gb": round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30, 1),
            "web_concurrency": os.environ.get("WEB_CONCURRENCY"), "gunicorn_threads": os.environ.get("GUNICORN_THREADS", "4"),
            "phase_seconds": PHASE_SECONDS}
    users = setup()
    print(f"setup: {len(users)} accounts signed in through the proxy, {sum(len(u['projects']) for u in users)} projects")
    res = {"host": host, "A_interactive_through_proxy": phase_a(users)}
    print("A", json.dumps(res["A_interactive_through_proxy"]))
    res["B_capacity_direct"] = {}
    for c in LEVELS:
        res["B_capacity_direct"][str(c)] = phase_b(users, c)
        print(f"B concurrency {c}", json.dumps(res["B_capacity_direct"][str(c)]))
    res["C_proxy_limit_burst"] = phase_c(users)
    print("C", json.dumps(res["C_proxy_limit_burst"]))
    with open(os.path.join(OUT, "load-results.json"), "w") as f:
        json.dump(res, f, indent=2)
    a, c = res["A_interactive_through_proxy"], res["C_proxy_limit_burst"]
    problems = []
    if a["errors_5xx"] or a["rate_limited_429"] or a["other_4xx"]:
        problems.append("interactive phase had errors or limits")
    if any(v["errors_5xx"] or v["other_4xx"] for v in res["B_capacity_direct"].values()):
        problems.append("capacity phase had errors")
    if c["rate_limited_429"] == 0 or c["errors_5xx"]:
        problems.append("the proxy limit did not hold cleanly")
    print("LOAD TEST: " + ("PASS" if not problems else "PROBLEMS: " + "; ".join(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
