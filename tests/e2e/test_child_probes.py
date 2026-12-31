"""QA phase, independent review QA-02/03/07: the browser child's new probes, through the real sandboxed child.

* The search-field probe types only into real search fields (never a chat box outside a form), and the page
  cannot send a data-changing request while it runs.
* The neighbouring-object probe's anonymous request carries no credential, also for header credentials (which
  the signed-in context adds to every same-origin request).
* The app's own API calls are recorded with the names of their auth headers only.
"""
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from webcheck.browser.proxy import EgressPolicy
from webcheck.browser.runner import BrowserRunner

pytestmark = pytest.mark.e2e
_problem = BrowserRunner().available()
if _problem:
    if os.environ.get("WEBCHECK_E2E_REQUIRED") == "1":
        raise RuntimeError(f"isolated browser runs are required but unavailable: {_problem}")
    pytest.skip(f"isolated browser runs unavailable: {_problem}", allow_module_level=True)

TOKEN = "Bearer qa-token-7c1d9e2f"
PAGE = """<!doctype html><html><head><title>Lab</title></head><body>
<div id="chat"><input type="text" id="message" placeholder="Say something"></div>
<div role="search"><input type="text" id="find" aria-label="Search"></div>
<div id="results"></div>
<script>
document.getElementById('message').addEventListener('keydown', e => {
  if (e.key === 'Enter') fetch('/chat', {method: 'POST', body: e.target.value}); });
document.getElementById('find').addEventListener('keydown', e => {
  if (e.key !== 'Enter') return;
  fetch('/search-log', {method: 'POST', body: e.target.value});              // must be blocked by the probe
  document.getElementById('results').textContent = 'Results for ' + e.target.value; });   // encoded: no markup
fetch('/api/items/2', {headers: {'Authorization': 'Bearer qa-token-7c1d9e2f'}});
</script></body></html>"""


def test_search_probe_and_object_probe_through_the_real_child():
    posts, seen_auth = [], []

    class H(BaseHTTPRequestHandler):
        def _send(h, status, body, ctype="text/html"):
            data = body.encode()
            h.send_response(status)
            h.send_header("Content-Type", ctype)
            h.send_header("Content-Length", str(len(data)))
            h.end_headers()
            h.wfile.write(data)

        def do_GET(h):
            path = urlsplit(h.path).path
            if path.startswith("/api/items/"):
                auth = h.headers.get("Authorization")
                seen_auth.append((path, auth))
                if auth != TOKEN:
                    return h._send(401, '{"error": "sign in"}', "application/json")
                n = int(path.rsplit("/", 1)[1])
                return h._send(200, json.dumps({"id": n, "owner_id": n}), "application/json")
            return h._send(200, PAGE)

        def do_POST(h):
            h.rfile.read(int(h.headers.get("Content-Length", 0) or 0))
            posts.append(urlsplit(h.path).path)
            h._send(204, "")

        def log_message(h, *a):
            pass
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        origin = f"http://127.0.0.1:{s.server_port}"
        policy = EgressPolicy(scope=("127.0.0.1",), dev_loopback={"127.0.0.1": {s.server_port}}, production=False)
        rr = BrowserRunner().run({"pages": [origin + "/"], "target_origin": origin, "crawl": True,
                                  "probe_inputs": True, "max_pages": 5, "screenshots": False},
                                 policy, secret_input={"kind": "bearer_token", "token": TOKEN.split(" ", 1)[1]})
        assert rr.ok, rr.stderr
        search = rr.data["search_probes"]
        assert len(search) == 1 and search[0]["hit"] is False and search[0]["blocked_writes"] >= 1, search
        assert posts == [], posts                         # neither the chat box nor the search sent a change
        objects = rr.data["object_probes"]
        assert objects and objects[0]["neighbours"], objects
        n = objects[0]["neighbours"][0]
        assert n["status"] == 200 and n["anonymous_status"] == 401, n     # the anonymous fetch had no token
        assert any(a is None for p, a in seen_auth if p == n["url"].replace(origin, "")), seen_auth
        calls = rr.data["api_calls"]
        assert any(c["auth_headers"] == ["authorization"] for c in calls)
        assert TOKEN not in json.dumps(rr.data) and TOKEN.split(" ", 1)[1] not in json.dumps(rr.data)
    finally:
        s.shutdown()
