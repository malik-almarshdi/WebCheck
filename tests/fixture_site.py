"""A tiny local website with deliberate problems, used by the test-suite.

Run standalone:  python tests/fixture_site.py 8765
"""
from __future__ import annotations

import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# 1x1 transparent PNG
PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000d49444154789c6360000002000154a24f5d0000000049454e44ae426082"
)

PAGES = {
    "/": """<!doctype html><html><head><title>Fixture Home</title>
<meta name="description" content="A fixture site for WebCheck tests.">
</head><body>
<h1>Home</h1>
<a href="/about">About</a>
<a href="/no-title">No title</a>
<a href="/no-meta">No meta</a>
<a href="/missing-page">Missing</a>
<a href="/server-error">Error</a>
<a href="/old">Old (redirect)</a>
<a href="/to-metadata">Redirect to cloud metadata</a>
<a href="https://external.example.org/page">External</a>
<a href="mailto:hi@example.com">Mail</a>
<a href="#top">Top</a>
<img src="/img/ok.png" alt="Logo">
<img src="/img/missing.png" alt="Missing image">
<img src="/img/fake.png" alt="Soft 404 image">
<img src="/img/ok.png">
<img src="https://cdn.example.org/pic.png" alt="cdn">
<form action="/submit" method="post"><input name="q"><button>Send</button></form>
</body></html>""",
    "/about": """<html><head><title>About</title><meta name="description" content="About us."></head>
<body><a href="/">Home</a><a href="/about#team">Team</a><a href="/deep/1">Deep</a>
<img src="img/ok.png" alt=""></body></html>""",
    "/no-title": """<html><head><meta name="description" content="Page without title"></head>
<body><a href="/">Home</a><img src="/img/ok.png"><img src="/img/ok.png"></body></html>""",
    "/no-meta": """<html><head><title></title></head><body><a href="/">Home</a></body></html>""",
    "/new": """<html><head><title>New</title><meta name="description" content="New page"></head><body>ok</body></html>""",
    "/deep/1": """<html><head><title>Deep 1</title><meta name="description" content="d"></head><body><a href="/deep/2">next</a></body></html>""",
    "/deep/2": """<html><head><title>Deep 2</title><meta name="description" content="d"></head><body><a href="/deep/3">next</a></body></html>""",
    "/deep/3": """<html><head><title>Deep 3</title><meta name="description" content="d"></head><body><a href="/deep/4">next</a></body></html>""",
    "/svg-title": """<html><head><meta name="description" content="svg"></head><body>
<svg role="img"><title>Search icon</title><circle r="4"/></svg><p>No document title here.</p></body></html>""",
    "/ar": """<html lang="ar" dir="rtl"><head><title>منصة إدارة الأزمات</title><meta name="description" content="وصف"></head>
<body><a href="/ar2">التالي</a></body></html>""",
    "/ar2": """<html lang="ar" dir="rtl"><head><title>منصة إدارة الأزمات</title><meta name="description" content="وصف"></head>
<body><a href="/ar">رجوع</a></body></html>""",
    "/deep/4": """<html><head><title>Deep 4</title><meta name="description" content="d"></head><body>end</body></html>""",
}

POSTS_RECEIVED = []
HITS = {}                 # request counters for the stateful /host/* emulations, keyed by path+query
_HITS_LOCK = threading.Lock()

OK_PAGE = (b'<!doctype html><html><head><title>Awake app</title><meta name="description" content="ok">'
           b'</head><body><h1>Hello</h1><a href="/about">About</a></body></html>')
# Shape of Render's free-tier loading interstitial (served while the app boots)
RENDER_LOADING = (b'<!doctype html><html><head><title>Render - Application loading</title>'
                  b'<meta http-equiv="refresh" content="5"></head><body><h1>Application loading</h1>'
                  b'<p>SERVICE WAKING UP</p></body></html>')
CF_CHALLENGE = (b'<!DOCTYPE html><html><head><title>Just a moment...</title></head><body>'
                b'<script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script></body></html>')
SPA_SHELL = (b'<!doctype html><html lang="ar"><head><meta charset="utf-8"><title>SPA</title>'
             b'<meta name="description" content="spa"><script type="module" src="/assets/index-abc.js"></script>'
             b'</head><body><div id="root"></div><noscript>You need to enable JavaScript.</noscript></body></html>')
REQUEST_LOG = []  # (method, path, Host header) for every request received


class Handler(BaseHTTPRequestHandler):
    server_version = "FixtureServer/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ctype="text/html; charset=utf-8", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _hit(self) -> int:
        with _HITS_LOCK:
            HITS[self.path] = HITS.get(self.path, 0) + 1
            return HITS[self.path]

    def _host_emulation(self, path, query):
        """Emulations of hosting-platform / protection behaviour (see tests)."""
        n = int(query.get("n", ["1"])[0])
        hit = self._hit()
        accept = self.headers.get("Accept", "")
        render = lambda routing, code=503: self._send(code, RENDER_LOADING if code == 503 else b"Service unavailable",
                                                      headers={"x-render-routing": routing, "rndr-id": "x"})
        if path == "/host/render-sleep":        # asleep for the first n requests, then awake
            return render("hibernate-pending-wake") if hit <= n else self._send(200, OK_PAGE)
        if path == "/host/render-hold":         # browsers get the loading page; plain clients are held
            if "text/html" in accept:
                return render("hibernate-pending-wake")
            time.sleep(0.2)
            return self._send(200, OK_PAGE)
        if path == "/host/render-forever":
            return render("hibernate-pending-wake")
        if path == "/host/render-wake-error":
            return render("hibernate-wake-error")
        if path == "/host/render-suspended":
            return self._send(503, b"<h1>This service has been suspended by its owner.</h1>",
                              headers={"x-render-routing": "suspend-by-user"})
        if path == "/host/render-nodeploy":
            return self._send(502, b"Not Found", headers={"x-render-routing": "no-deploy"})
        if path == "/host/cf-challenge":
            return self._send(403, CF_CHALLENGE, headers={"Server": "cloudflare", "cf-mitigated": "challenge"})
        if path == "/host/cf-503":
            return self._send(503, CF_CHALLENGE, headers={"Server": "cloudflare"})
        if path == "/host/flaky":               # transient: n failures, then OK
            code = int(query.get("code", ["503"])[0])
            return self._send(code, b"temporarily unavailable") if hit <= n else self._send(200, OK_PAGE)
        if path == "/host/retry-after":
            return self._send(503, b"busy", headers={"Retry-After": "1"}) if hit <= 1 else self._send(200, OK_PAGE)
        if path == "/host/status":              # always the given status
            return self._send(int(query.get("code", ["503"])[0]), b"error")
        if path == "/host/drop":                # first n requests: connection closed without a response
            if hit <= n:
                self.close_connection = True
                return
            return self._send(200, OK_PAGE)
        if path == "/host/flaky-link-page":
            k = query.get("k", ["x"])[0]
            return self._send(200, (f'<html><head><title>FL</title><meta name="description" content="x"></head><body>'
                                    f'<a href="/host/flaky?k={k}&n=1">sometimes 503</a></body></html>').encode())
        return self._send(404, b"no such emulation")

    def do_GET(self):
        REQUEST_LOG.append((self.command, self.path, self.headers.get("Host")))
        path = self.path.split("?")[0]
        if path.startswith("/host/"):
            from urllib.parse import parse_qs, urlsplit
            return self._host_emulation(path, parse_qs(urlsplit(self.path).query))
        if path == "/spa":
            return self._send(200, SPA_SHELL)
        if path == "/redirect":
            from urllib.parse import parse_qs, urlsplit
            target = parse_qs(urlsplit(self.path).query).get("to", ["/"])[0]
            return self._send(302, b"", headers={"Location": target})
        if path in PAGES:
            return self._send(200, PAGES[path].encode())
        if path == "/img/ok.png":
            return self._send(200, PNG, "image/png")
        if path == "/img/fake.png":
            return self._send(200, b"<html>not found</html>")
        if path == "/rate-limited":
            return self._send(429, b"slow down", headers={"Retry-After": "1"})
        if path == "/rl-page":
            return self._send(200, b'<html><head><title>RL</title><meta name="description" content="x"></head>'
                                   b'<body><a href="/rate-limited">x</a></body></html>')
        if path == "/server-error":
            return self._send(500, b"boom")
        if path == "/old":
            return self._send(301, b"", headers={"Location": "/new"})
        if path == "/to-metadata":
            return self._send(302, b"", headers={"Location": "http://169.254.169.254/latest/meta-data/"})
        if path == "/loop":
            return self._send(302, b"", headers={"Location": "/loop"})
        return self._send(404, b"<html><title>404</title>Not found</html>")

    do_HEAD = do_GET

    def do_POST(self):
        POSTS_RECEIVED.append(self.path)
        self._send(200, b"posted")


def start(port: int = 0):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Fixture site on http://127.0.0.1:{port}/")
    srv.serve_forever()
