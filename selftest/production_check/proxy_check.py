"""The production reverse proxy, checked with the real configuration (production readiness: "production
configuration has been tested").

Renders ``deploy/nginx/nginx.conf`` and ``deploy/nginx/webcheck_proxy.conf`` for this machine with only the
substitutions an operator makes anyway (host name, certificate and temp paths, the web app's address, ports), plus
two lab-only compatibility edits that are printed when used: nginx older than 1.25.1 spells ``http2 on;`` as
``listen ... http2`` (production pins nginx 1.28), and IPv6 listeners are dropped on a kernel without IPv6. Then
runs ``nginx -t`` and checks the proxy's own rules against the running production web app:

* port 8080 only redirects to HTTPS (308) and serves the health location to loopback;
* an unknown host name gets no TLS handshake; TLS 1.0/1.1 are refused, TLS 1.2 and 1.3 accepted;
* one HSTS header; no nginx version in ``Server``;
* ``/metrics`` and ``/healthz/...`` are not reachable through the proxy, even with the monitoring token;
* ``POST /login`` is rate limited (429) by the proxy;
* the access log carries neither query strings nor the one-time tokens of ``/reset/`` and ``/invitations/``;
* a spoofed ``X-Forwarded-For`` does not reach the app (the proxy replaces it).

Usage (from run.sh, after the web app is up on 127.0.0.1:8000):
    python proxy_check.py RUN_DIR OUT_DIR TLS_DIR MONITORING_TOKEN_FILE
Prints PASS/FAIL lines; exit status 1 if any check fails.
"""
from __future__ import annotations

import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
HTTP_PORT, HTTPS_PORT, HOST = 9080, 9444, "localhost"     # the lab certificate's DNS name
FAILED: list[str] = []


def check(name: str, ok: bool, evidence: str = "") -> bool:
    print(f"{'PASS' if ok else 'FAIL'}  proxy: {name}" + (f"  [{evidence[:160]}]" if evidence else ""), flush=True)
    if not ok:
        FAILED.append(name)
    return ok


def nginx_version() -> tuple[int, int, int]:
    out = subprocess.run(["nginx", "-v"], capture_output=True, text=True).stderr
    m = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", out)
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


def ipv6_available() -> bool:
    try:
        socket.socket(socket.AF_INET6, socket.SOCK_STREAM).close()
        return True
    except OSError:
        return False


def render(run: str, out: str, tls: str) -> str:
    d = os.path.join(run, "prodproxy")
    os.makedirs(os.path.join(d, "acme"), exist_ok=True)
    conf = open(os.path.join(ROOT, "deploy/nginx/nginx.conf"), encoding="utf-8").read()
    proxy = open(os.path.join(ROOT, "deploy/nginx/webcheck_proxy.conf"), encoding="utf-8").read()
    subs = [
        ("include /etc/nginx/mime.types;", f"include {'/etc/nginx/mime.types' if os.path.exists('/etc/nginx/mime.types') else os.path.join(d, 'mime.types')};"),
        ("pid /tmp/nginx.pid;", f"pid {d}/nginx.pid;"),
        ("access_log /dev/stdout webcheck;", f"access_log {out}/prodproxy-access.log webcheck;"),
        ("error_log /dev/stderr warn;", f"error_log {out}/prodproxy-error.log warn;"),
        ("server web:8000", "server 127.0.0.1:8000"),
        ("/etc/nginx/tls/fullchain.pem", f"{tls}/server.pem"),
        ("/etc/nginx/tls/privkey.pem", f"{tls}/server.key"),
        ("/etc/nginx/webcheck_proxy.conf", f"{d}/webcheck_proxy.conf"),
        ("root /var/www/acme;", f"root {d}/acme;"),
        ("webcheck.example.com", HOST),
        ("listen 8080", f"listen 127.0.0.1:{HTTP_PORT}"), ("listen [::]:8080", f"listen [::1]:{HTTP_PORT}"),
        ("listen 8443", f"listen 127.0.0.1:{HTTPS_PORT}"), ("listen [::]:8443", f"listen [::1]:{HTTPS_PORT}"),
    ]
    for tmp in ("client-body", "proxy", "fastcgi", "uwsgi", "scgi"):
        subs.append((f"/tmp/nginx-{tmp}", f"{d}/{tmp}"))
    for a, b in subs:
        if a not in conf:
            raise SystemExit(f"render: {a!r} not found in deploy/nginx/nginx.conf (the check needs updating)")
        conf = conf.replace(a, b)
    if nginx_version() < (1, 25, 1):
        print(f"NOTE  proxy: nginx {'.'.join(map(str, nginx_version()))} here: 'http2 on;' rendered as "
              "'listen ... http2' (production pins nginx 1.28; a host install needs nginx >= 1.25.1)")
        conf = conf.replace("        http2 on;\n", "")
        conf = re.sub(rf"(listen \S+:{HTTPS_PORT} ssl);", r"\1 http2;", conf)
    if not ipv6_available():
        print("NOTE  proxy: no IPv6 on this kernel: IPv6 listeners dropped")
        conf = "\n".join(line for line in conf.splitlines() if "listen [::1]" not in line) + "\n"
    open(os.path.join(d, "nginx.conf"), "w", encoding="utf-8").write(conf)
    open(os.path.join(d, "webcheck_proxy.conf"), "w", encoding="utf-8").write(proxy)
    return os.path.join(d, "nginx.conf")


def curl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["curl", "-s", "--noproxy", "*", "--max-time", "10", *args], capture_output=True, text=True)


def tls_handshake(version: ssl.TLSVersion, server_name: str, cafile: str) -> str:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile)
    ctx.check_hostname = False
    try:
        ctx.minimum_version = ctx.maximum_version = version
        if version < ssl.TLSVersion.TLSv1_2:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")   # so the CLIENT really offers it: a refusal is the server's
    except (ValueError, ssl.SSLError):
        return "client cannot offer this version"
    try:
        with socket.create_connection(("127.0.0.1", HTTPS_PORT), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=server_name) as s:
                return f"accepted {s.version()}"
    except (ssl.SSLError, OSError) as e:
        return f"refused ({type(e).__name__})"


def _client_can_offer_tls11(version=ssl.TLSVersion.TLSv1_1) -> bool:
    """Control for the TLS 1.0/1.1 checks: a throw-away local server that allows the version (security level 0)."""
    import threading
    import tempfile
    sys.path.insert(0, os.path.join(ROOT, "tests"))
    from _tls import make_lab_ca
    d = tempfile.mkdtemp()
    paths = make_lab_ca(d, days=1)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        sctx.minimum_version = version
        sctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        sctx.load_cert_chain(paths["cert"], paths["key"])
    except (ValueError, ssl.SSLError):
        return False
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        try:
            c, _ = srv.accept()
            with sctx.wrap_socket(c, server_side=True):
                pass
        except (ssl.SSLError, OSError):
            pass
    threading.Thread(target=serve, daemon=True).start()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ctx.maximum_version = version
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with ctx.wrap_socket(raw) as s:
                return s.version() == {ssl.TLSVersion.TLSv1: "TLSv1", ssl.TLSVersion.TLSv1_1: "TLSv1.1"}[version]
    except (ssl.SSLError, OSError, ValueError):
        return False
    finally:
        srv.close()
        shutil.rmtree(d, ignore_errors=True)


def main() -> int:
    run, out, tls, token_file = sys.argv[1:5]
    token = open(token_file, encoding="utf-8").read().strip()
    ca = os.path.join(tls, "ca.pem")
    path = render(run, out, tls)
    t = subprocess.run(["nginx", "-t", "-c", path], capture_output=True, text=True)
    if not check("nginx -t on the rendered deploy/nginx/nginx.conf", t.returncode == 0, t.stderr.strip().splitlines()[-1]):
        return 1
    subprocess.run(["nginx", "-c", path], check=True)
    pidfile = os.path.join(os.path.dirname(path), "nginx.pid")
    try:
        base = f"https://{HOST}:{HTTPS_PORT}"
        for _ in range(40):
            if curl("--cacert", ca, "-o", "/dev/null", "-w", "%{http_code}", base + "/healthz").stdout == "200":
                break
            time.sleep(0.25)
        r = curl("-o", "/dev/null", "-w", "%{http_code} %{redirect_url}", f"http://127.0.0.1:{HTTP_PORT}/login?next=/x")
        check("port 8080 redirects to HTTPS with 308", r.stdout.startswith("308 https://localhost/login"), r.stdout)
        r = curl("-o", "/dev/null", "-w", "%{http_code}", f"http://127.0.0.1:{HTTP_PORT}/nginx-health")
        check("container health location answers on loopback (204)", r.stdout == "204", r.stdout)
        check("unknown host name: no TLS handshake",
              tls_handshake(ssl.TLSVersion.TLSv1_2, "attacker.example", ca).startswith("refused"))
        offered = {v: _client_can_offer_tls11(v) for v in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1)}
        for v, ok in offered.items():
            print(f"NOTE  proxy: this client {'can' if ok else 'cannot'} complete {v.name} with a permissive local server")
        for v, want in ((ssl.TLSVersion.TLSv1, False), (ssl.TLSVersion.TLSv1_1, False), (ssl.TLSVersion.TLSv1_2, True), (ssl.TLSVersion.TLSv1_3, True)):
            res = tls_handshake(v, HOST, ca)
            if res == "client cannot offer this version":
                print(f"NOTE  proxy: {v.name} not offered by this client's OpenSSL; not checked")
                continue
            if v < ssl.TLSVersion.TLSv1_2 and not offered[v]:
                print(f"NOTE  proxy: {v.name} refusal not conclusive (this client cannot do {v.name} at all); not counted")
                continue
            check(f"{v.name} {'accepted' if want else 'refused'}", res.startswith("accepted") == want, res)
        h = curl("--cacert", ca, "-D", "-", "-o", "/dev/null", base + "/login").stdout
        hsts = [ln for ln in h.splitlines() if ln.lower().startswith("strict-transport-security:")]
        check("exactly one HSTS header", len(hsts) == 1, "; ".join(hsts))
        server = [ln for ln in h.splitlines() if ln.lower().startswith("server:")]
        check("no nginx version in Server", not any(re.search(r"\d", ln) for ln in server), "; ".join(server))
        for p in ("/metrics", "/healthz/details"):
            r = curl("--cacert", ca, "-o", "/dev/null", "-w", "%{http_code}", "-H", f"Authorization: Bearer {token}",
                     base + p)
            check(f"{p} not reachable through the proxy, even with the token", r.stdout == "404", r.stdout)
        r = curl("--cacert", ca, base + "/healthz")
        check("public /healthz passes through", '"ok":true' in r.stdout.replace(" ", ""), r.stdout)
        codes, bodies = [], []
        for _ in range(9):
            r = curl("--cacert", ca, "-w", "\n%{http_code}", "-X", "POST", "-d", "email=x@lab.test", base + "/login")
            body, _, code = r.stdout.rpartition("\n")
            codes.append(code)
            bodies.append(body)
        from_nginx = [b for c, b in zip(codes, bodies, strict=True) if c == "429" and "<center>nginx</center>" in b]
        check("POST /login rate limited by the proxy (429 after the burst, nginx's own page)",
              bool(from_nginx) and codes.index("429") >= 5, " ".join(codes))
        secret = "s3cr3tT0kenDoNotLog"
        for p in (f"/reset/{secret}", f"/invitations/{secret}", f"/login?next={secret}"):
            curl("--cacert", ca, "-o", "/dev/null", base + p)
        time.sleep(0.3)
        log = open(os.path.join(out, "prodproxy-access.log"), encoding="utf-8").read()
        check("access log has no one-time tokens or query strings", secret not in log and "/reset/[redacted]" in log
              and "/invitations/[redacted]" in log, f"{len(log.splitlines())} lines")
        # X-Forwarded-For from the client is replaced: the app's access log (gunicorn) sees the proxy's address
        spoof = "203.0.113.77"
        probe = "/webcheck-spoof-probe"
        curl("--cacert", ca, "-o", "/dev/null", "-H", f"X-Forwarded-For: {spoof}", "-H", f"X-Real-IP: {spoof}",
             base + probe)
        time.sleep(0.5)
        glog = os.path.join(out, "gunicorn-access.log")        # deploy/gunicorn.conf.py's format: "<XFF> via <peer>"
        lines = [ln for ln in open(glog, encoding="utf-8", errors="replace") if probe in ln] if os.path.exists(glog) else []
        check("a client's X-Forwarded-For / X-Real-IP does not reach the app (XFF is the proxy-seen address)",
              bool(lines) and all(ln.startswith("127.0.0.1 via 127.0.0.1") for ln in lines),
              lines[-1].strip() if lines else "no app log line")
    finally:
        if os.path.exists(pidfile):
            subprocess.run(["kill", open(pidfile).read().strip()], check=False)
        shutil.rmtree(os.path.join(os.path.dirname(path), "client-body"), ignore_errors=True)
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
