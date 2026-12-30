"""Runs inside the sandbox (no network but the relay): one browser job, results to the run directory.

Reads ``job.json`` and writes ``results.json`` plus evidence files under ``out/``. The parent treats all
of it as untrusted (``runner.py``). ``job.json`` never contains credentials: when the job says
``stdin_secrets``, the credential arrives once on standard input (from the worker, never written to disk),
is used only to sign in or to add auth headers **to the target origin only**, and every value is masked in
screenshots (a screenshot showing one as text is withheld).

Chromium is hardened: its own sandbox on, non-root, a fresh profile and context, the proxy for every
request including loopback (``<-loopback>``), WebRTC limited to proxied TCP (and there is no UDP route
anyway), QUIC, background networking, component updates, sync, translation and safe-browsing pings off,
service workers blocked, downloads refused, no permissions granted.
"""
from __future__ import annotations

import json
import os
import re
import socket
import sys
import time

CHROMIUM_ARGS = [
    "--disable-quic", "--disable-background-networking", "--disable-component-update", "--disable-sync",
    "--disable-domain-reliability", "--disable-breakpad", "--disable-client-side-phishing-detection",
    "--no-first-run", "--no-default-browser-check", "--disable-default-apps", "--disable-extensions",
    "--metrics-recording-only", "--no-pings", "--disable-features=Translate,OptimizationHints,MediaRouter,"
    "DialMediaRouteProvider,AutofillServerCommunication,InterestFeedContentSuggestions,CertificateTransparencyComponentUpdater",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--proxy-bypass-list=<-loopback>",
]
NO_SERVICE_WORKERS = """(() => {
  try { delete Navigator.prototype.serviceWorker; } catch (e) {}
  if ('serviceWorker' in navigator) {
    try { Object.defineProperty(Navigator.prototype, 'serviceWorker', {get: () => undefined, configurable: false}); }
    catch (e) {}
  }
})();"""
MAX_HTML = 2 * 1024 * 1024
MAX_EVENTS = 200
MAX_STDIN = 64 * 1024

# Inventory collected from every page (forms, scripts, libraries): read-only DOM inspection
INVENTORY = """() => {
  const forms = Array.from(document.forms).slice(0, 50).map(f => ({
    action: f.action || location.href, method: (f.getAttribute('method') || 'get').toLowerCase(),
    inputs: Array.from(f.elements).slice(0, 100).map(e => ({name: (e.name || '').slice(0, 80),
      type: (e.type || e.tagName || '').toLowerCase(), required: !!e.required,
      autocomplete: (e.getAttribute('autocomplete') || '').slice(0, 40),
      hasLabel: !!(e.labels && e.labels.length) || !!e.getAttribute('aria-label')})),
    hidden_names: Array.from(f.querySelectorAll('input[type=hidden]')).map(e => (e.name || '').slice(0, 80)),
    novalidate: f.noValidate}));
  const scripts = Array.from(document.scripts).slice(0, 200).map(s => ({src: s.src || null,
    integrity: s.integrity || null, crossorigin: s.crossOrigin || null}));
  const styles = Array.from(document.querySelectorAll('link[rel~=stylesheet]')).slice(0, 200).map(l => ({
    src: l.href, integrity: l.integrity || null}));
  const libs = {};
  const g = (f) => { try { return f(); } catch (e) { return undefined; } };
  const v = {
    jquery: g(() => window.jQuery && window.jQuery.fn && window.jQuery.fn.jquery),
    'jquery-ui': g(() => window.jQuery && window.jQuery.ui && window.jQuery.ui.version),
    angularjs: g(() => window.angular && window.angular.version && window.angular.version.full),
    react: g(() => window.React && window.React.version),
    vue: g(() => window.Vue && window.Vue.version),
    lodash: g(() => window._ && window._.VERSION),
    moment: g(() => window.moment && window.moment.version),
    bootstrap: g(() => window.bootstrap && window.bootstrap.Tooltip && window.bootstrap.Tooltip.VERSION) ||
               g(() => window.jQuery && window.jQuery.fn.tooltip && window.jQuery.fn.tooltip.Constructor.VERSION),
    handlebars: g(() => window.Handlebars && window.Handlebars.VERSION),
    dompurify: g(() => window.DOMPurify && window.DOMPurify.version),
  };
  for (const [k, x] of Object.entries(v)) if (typeof x === 'string') libs[k] = x.slice(0, 40);
  const resources = g(() => performance.getEntriesByType('resource').slice(0, 500).map(r => r.name.slice(0, 500))) || [];
  return {forms, scripts, styles, libraries: libs, resources};
}"""


def _direct_probe(host: str, port: int) -> dict:
    """Try to reach a destination without the proxy: must always fail (no route)."""
    try:
        socket.create_connection((host, port), timeout=3).close()
        return {"target": f"{host}:{port}", "connected": True}
    except OSError as exc:
        return {"target": f"{host}:{port}", "connected": False, "error": exc.__class__.__name__,
                "errno": getattr(exc, "errno", None)}


def _socket_probe(path: str) -> dict:
    """Try a host service's Unix socket: must fail (private mounts hide them)."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect(path)
        return {"path": path, "connected": True}
    except OSError as exc:
        return {"path": path, "connected": False, "error": exc.__class__.__name__}
    finally:
        s.close()


def _readable(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            f.read(1)
        return True
    except OSError:
        return False


def _writable(path: str) -> bool:
    try:
        with open(path, "w") as f:
            f.write("x")
        os.unlink(path)
        return True
    except OSError:
        return False


def _fill(directory: str, total: int) -> int:
    written, chunk = 0, b"\0" * (1 << 20)
    try:
        with open(os.path.join(directory, "fill.bin"), "wb") as f:
            while written < total:
                f.write(chunk)
                written += len(chunk)
    except OSError:
        pass
    try:
        os.unlink(os.path.join(directory, "fill.bin"))
    except OSError:
        pass
    return written


def _spawn_escapee(token: str) -> None:
    if os.fork() == 0:
        os.setsid()
        if os.fork() == 0:
            os.execvp(sys.executable, [sys.executable, "-c", "import time; time.sleep(300)", token])
        os._exit(0)
    os.wait()


def _processes() -> list[str]:
    out = []
    for pid in os.listdir("/proc"):
        if pid.isdigit():
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    out.append(f.read().replace(b"\0", b" ").decode(errors="replace").strip()[:200])
            except OSError:
                continue
    return out


def _listing(path: str):
    try:
        return sorted(os.listdir(path))[:100]
    except OSError as exc:
        return f"error: {exc.__class__.__name__}"


def _bounded(items: list, item) -> None:
    if len(items) < MAX_EVENTS:
        items.append(item)


def run(run_dir: str, write_dir: str | None = None) -> int:
    """``run_dir``: the job (read-only inside the sandbox); ``write_dir``: where results go (a capped tmpfs)."""
    with open(os.path.join(run_dir, "job.json"), encoding="utf-8") as f:
        job = json.load(f)
    write_dir = write_dir or run_dir
    out_dir = os.path.join(write_dir, "out")
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    result: dict = {"ok": False, "direct_probes": [], "pages": [], "page_probes": []}
    result["direct_probes"] = [_direct_probe(h, int(p)) for h, p in job.get("direct_probes", [])]
    result["uid"] = os.geteuid()                                   # non-root inside (sandbox.INNER_UID)
    try:                                   # this network namespace's interfaces (sysfs shows the host's)
        result["interfaces"] = sorted(name for _, name in socket.if_nameindex())
    except OSError:
        result["interfaces"] = None

    result["socket_probes"] = [_socket_probe(p) for p in job.get("socket_probes", [])]
    result["readable"] = {p: _readable(p) for p in job.get("read_paths", [])}
    result["root_entries"] = sorted(os.listdir("/"))
    result["write_root"] = _writable("/webcheck-write-test")
    result["writable"] = {p: _writable(os.path.join(p, "webcheck-write-test")) for p in job.get("write_paths", [])}
    if job.get("fill_bytes"):                       # tests: try to fill the disk (review P3-18)
        result["filled"] = _fill(os.path.join(run_dir), int(job["fill_bytes"])) + \
            _fill(write_dir, int(job["fill_bytes"]))
    if job.get("rename_ctl"):                       # tests: the socket directory must not be replaceable (P3-14)
        try:
            os.rename(os.path.join(os.path.dirname(run_dir), "ctl"), os.path.join(run_dir, "stolen-ctl"))
            result["ctl_renamed"] = True
        except OSError:
            result["ctl_renamed"] = False
    if job.get("escapee"):                          # tests: a double-forked, setsid process that tries to outlive us
        _spawn_escapee(str(job["escapee"]))
        for _ in range(50):
            if any(str(job["escapee"]) in p for p in _processes()):
                break
            time.sleep(0.05)
    result["processes"] = _processes()
    result["listings"] = {d: _listing(d) for d in job.get("list_dirs", [])}
    from webcheck.browser.relay import Relay
    relay = Relay(os.path.join(os.path.dirname(run_dir), "ctl", "proxy.sock")).start()   # run_dir is .../work
    secrets = [s for s in job.get("secrets", []) if isinstance(s, str) and len(s) >= 4]
    cred: dict = {}
    if job.get("stdin_secrets"):
        try:
            cred = json.loads(sys.stdin.buffer.read(MAX_STDIN) or b"{}")
        except ValueError:
            cred = {}
        sys.stdin.close()
        secrets += [v for k, v in cred.items() if k not in ("kind",) and isinstance(v, str) and len(v) >= 4
                    and k in SECRET_FIELDS]
        IDENTIFIERS[:] = [v for k, v in cred.items() if k == "username" and isinstance(v, str) and len(v) >= 4]
    if job.get("trusted_ca_pem"):
        result["trusted_ca"] = _trust_ca(str(job["trusted_ca_pem"]))
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser = pw.chromium.launch(chromium_sandbox=True, args=CHROMIUM_ARGS,
                                         proxy={"server": f"http://127.0.0.1:{relay.port}", "bypass": "<-loopback>"})
            result["browser"] = browser.version
            context = browser.new_context(service_workers="block", accept_downloads=False, ignore_https_errors=False,
                                          permissions=[], java_script_enabled=True,
                                          viewport={"width": 1280, "height": 900})
            # Playwright's "block" setting did not stop a registration in testing: remove the API itself before
            # any page script runs (a service worker could intercept the run's request controls)
            context.add_init_script(NO_SERVICE_WORKERS)
            context.set_default_timeout(int(job.get("page_timeout_ms", 15000)))
            deadline = time.monotonic() + float(job.get("total_seconds", 120))
            if cred and job.get("target_origin"):
                result["login"] = _authenticate(context, job, cred, out_dir, secrets)
                cred = {}                                           # not kept for the rest of the run
            queue = [u for u in job.get("pages", []) if isinstance(u, str)]
            seen = {_page_key(u) for u in queue}
            kinds: dict[str, int] = {}
            i = 0
            while queue and i < int(job.get("max_pages", 20)):
                if time.monotonic() > deadline:
                    result["stopped"] = "time limit"
                    break
                url = queue.pop(0)
                rec = _visit(context, i, url, job, out_dir, secrets)
                result["pages"].append(rec)
                i += 1
                if job.get("crawl") and job.get("target_origin"):          # signed-in, same-origin discovery
                    for link in rec.get("links") or []:
                        key = _page_key(link)
                        if key in seen or not _crawlable(link, job["target_origin"]):
                            continue
                        seen.add(key)
                        kind = _pattern(link)
                        if kinds.get(kind, 0) >= PER_PATTERN:
                            continue
                        kinds[kind] = kinds.get(kind, 0) + 1
                        queue.append(link.split("#", 1)[0])
            if job.get("probe_inputs") and job.get("target_origin") and time.monotonic() < deadline:
                result["input_probes"] = _probe_inputs(context, result["pages"], job, deadline)
            if job.get("restricted_paths") and job.get("target_origin"):
                result["restricted"] = [_restricted(context, job, p) for p in job["restricted_paths"][:20]]
            result["cookies"] = [{"name": c["name"][:80], "domain": c["domain"][:200], "path": c["path"][:200],
                                  "secure": c["secure"], "httpOnly": c["httpOnly"], "sameSite": c["sameSite"],
                                  "session": c.get("expires", -1) in (-1, None)}
                                 for c in context.cookies()[:100]]           # names and flags only, never values
            if job.get("page_probes"):
                result["page_probes"] = _page_probes(context, job["page_probes"], job.get("probe_origin"))
            context.close()
            browser.close()
        result["ok"] = True
    except Exception as exc:                                   # noqa: BLE001 - reported to the parent
        result["error"] = f"{exc.__class__.__name__}: {str(exc).splitlines()[0][:300] if str(exc) else ''}"
    finally:
        relay.stop()
    tmp = os.path.join(write_dir, "results.json.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(result, f)
    os.replace(tmp, os.path.join(write_dir, "results.json"))
    return 0


SKIP_LINK = re.compile(r"(log-?out|sign-?out|delete|remove|destroy|revoke|deactivate|unsubscribe|reset|download)", re.I)
SKIP_EXT = re.compile(r"\.(pdf|zip|gz|tar|png|jpe?g|gif|svg|webp|ico|css|js|json|xml|txt|csv|xlsx?|docx?)(\?|$)", re.I)


def _page_key(url: str) -> str:
    return url.split("#", 1)[0].rstrip("/")


_ID_SEGMENT = re.compile(r"^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|\d+)$", re.I)


def _pattern(url: str) -> str:
    """The page's route with ids replaced (/websites/<id>), query names without values: one kind of page."""
    from urllib.parse import parse_qsl, urlsplit
    p = urlsplit(url)
    path = "/".join("{id}" if _ID_SEGMENT.match(seg) else seg for seg in p.path.split("/"))
    return path + "?" + "&".join(sorted(k for k, _ in parse_qsl(p.query, keep_blank_values=True)))


PER_PATTERN = 2          # pages of one kind visited at most (a list of 50 websites is not 50 kinds of page)


_PEM_CERT = re.compile(r"\A(\s*-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*)+\Z")


def _trust_ca(pem: str) -> str:
    """The operator's extra CA (WEBCHECK_EXTRA_CA_FILE), added to Chromium's certificate database in this run's own
    HOME (a fresh tmpfs inside the sandbox), as a CA for TLS servers only. Certificate errors are never ignored:
    a site whose certificate does not chain to a trusted CA still fails. Returns "added" or the reason it was not."""
    import subprocess
    if len(pem) > 20_000 or not _PEM_CERT.match(pem):
        return "refused: not PEM certificates"
    home = os.environ.get("HOME") or "/tmp"
    db = os.path.join(home, ".pki", "nssdb")
    try:
        os.makedirs(db, mode=0o700, exist_ok=True)
        ca = os.path.join(home, "webcheck-extra-ca.pem")
        with open(ca, "w", encoding="ascii") as f:
            f.write(pem)
        for args in (["-N", "--empty-password"], ["-A", "-t", "C,,", "-n", "webcheck-extra-ca", "-i", ca]):
            subprocess.run(["certutil", "-d", f"sql:{db}", *args], check=True, capture_output=True, timeout=30)
        return "added"
    except (OSError, subprocess.SubprocessError) as exc:
        return f"failed: {exc.__class__.__name__}"


def _crawlable(url: str, origin: str) -> bool:
    """Same origin, an HTML-looking page, and nothing that sounds like an action (crawling only reads)."""
    return (_origin(url) == origin.lower() and not SKIP_LINK.search(url) and not SKIP_EXT.search(url.split("#")[0])
            and url.lower().startswith(("http://", "https://")))


def _visit(context, i: int, url: str, job: dict, out_dir: str, secrets: list[str]) -> dict:
    page = context.new_page()
    rec: dict = {"url": url, "console": [], "page_errors": [], "failed_requests": [], "http_errors": []}
    page.on("console", lambda m: _bounded(rec["console"], {"type": m.type, "text": m.text[:500]})
            if m.type in ("error", "warning") else None)
    page.on("pageerror", lambda e: _bounded(rec["page_errors"], str(e)[:500]))
    page.on("requestfailed", lambda r: _bounded(rec["failed_requests"],
                                                {"url": r.url[:500], "method": r.method,
                                                 "error": (r.failure or "")[:200]}))
    page.on("response", lambda r: _bounded(rec["http_errors"], {"url": r.url[:500], "status": r.status})
            if r.status >= 400 else None)
    try:
        response = page.goto(url, wait_until="load")
        rec["status"] = response.status if response else None
        if response is not None and response.headers.get("x-webcheck-egress") == "refused":
            rec["egress_refused"] = True                   # the proxy's refusal, not the site's answer
        rec["final_url"] = page.url
        rec["title"] = page.title()[:300]
        rec["links"] = page.eval_on_selector_all("a[href]", "els => els.slice(0, 500).map(e => e.href)")
        rec["inventory"] = page.evaluate(INVENTORY)
        if job.get("responsive") and i < 15:                 # a phone-sized viewport: wider content overflows
            page.set_viewport_size({"width": 390, "height": 844})
            page.wait_for_timeout(150)
            rec["mobile_overflow"] = page.evaluate(
                "() => Math.max(0, document.documentElement.scrollWidth - window.innerWidth)")
            page.set_viewport_size({"width": 1280, "height": 900})
        if job.get("html", True):
            html = page.content()[:MAX_HTML]
            name = f"page-{i}.html"
            with open(os.path.join(out_dir, name), "w", encoding="utf-8") as f:
                f.write(html)
            rec["html"] = name
        if job.get("screenshots", True):
            rec.update(_screenshot(page, i, job, out_dir, secrets))
    except Exception as exc:                                   # noqa: BLE001 - recorded per page
        if "Download is starting" in str(exc):                 # a file link, not a page: downloads are refused
            rec["download"] = True
            return rec
        rec["error"] = f"{exc.__class__.__name__}: {str(exc).splitlines()[0][:300] if str(exc) else ''}"
    finally:
        page.close()
    return rec


IDENTIFIERS: list[str] = []      # the sign-in name: blacked out where it shows, unlike a secret it does not withhold


def _screenshot(page, i: int, job: dict, out_dir: str, secrets: list[str]) -> dict:
    """Mask sensitive fields; withhold the screenshot if a secret (password, token, value) is visible as text.

    The sign-in name is shown on most signed-in pages ("Signed in as …"): withholding every such screenshot left
    signed-in scans without visual evidence (self-test round 3), so it is blacked out instead."""
    strong = [s for s in secrets if s not in IDENTIFIERS]
    if secrets:
        visible = page.evaluate("""() => document.body ? document.body.innerText : ''""") or ""
        values = page.evaluate("""() => Array.from(document.querySelectorAll('input:not([type=password]),textarea'))
                                   .map(e => e.value)""") or []
        if any(s in visible or any(s in v for v in values) for s in strong):
            return {"screenshot_withheld": "a registered secret was visible on the page"}
        for ident in IDENTIFIERS:                       # fields holding the name are masked too
            page.evaluate("""(n) => document.querySelectorAll('input,textarea').forEach(e => {
                               if ((e.value || '').includes(n)) e.setAttribute('data-webcheck-mask', '1'); })""", ident)
    selectors = ["input[type=password]", "[autocomplete*=password]", "[autocomplete*=cc-]", "[data-webcheck-mask]",
                 *job.get("mask_selectors", [])]
    masks = [page.locator(sel) for sel in selectors] + [page.get_by_text(n, exact=False) for n in IDENTIFIERS]
    name = f"shot-{i}.png"
    page.screenshot(path=os.path.join(out_dir, name), full_page=False, mask=masks, mask_color="#000000")
    return {"screenshot": name}


SECRET_FIELDS = ("password", "token", "value", "username")


def _origin(url: str) -> str:
    from urllib.parse import urlsplit
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}".lower()


def _authenticate(context, job: dict, cred: dict, out_dir: str, secrets: list[str]) -> dict:
    """Sign in with the credential. Header-type credentials are added only to requests for the target origin
    (a third-party host on the page never sees them); a form login fills the fields and submits once."""
    import base64
    kind, target = cred.get("kind"), job["target_origin"].lower()
    headers: dict[str, str] = {}
    if kind == "http_basic":
        raw = f"{cred.get('username', '')}:{cred.get('password', '')}".encode()
        headers["Authorization"] = "Basic " + base64.b64encode(raw).decode()
    elif kind == "bearer_token":
        headers["Authorization"] = f"Bearer {cred.get('token', '')}"
    elif kind == "header":
        headers[str(cred.get("name", "X-Api-Key"))[:100]] = str(cred.get("value", ""))
    elif kind == "cookie":
        context.add_cookies([{"name": str(cred.get("name", "session"))[:100], "value": str(cred.get("value", "")),
                              "url": target + "/", "secure": target.startswith("https://"), "httpOnly": True,
                              "sameSite": "Lax"}])
        return {"kind": kind, "ok": True, "method": "cookie added for the target origin"}
    if headers:
        def add(route, request):
            if _origin(request.url) == target:
                # fetched here without following redirects (review P5R-04: continue_() re-sends overridden
                # headers on every redirect, including to other origins); the browser then follows any
                # redirect as a new request, which comes back through this handler without the credential
                route.fulfill(response=route.fetch(headers={**request.headers, **headers}, max_redirects=0))
            else:
                route.continue_()
        context.route("**/*", add)
        return {"kind": kind, "ok": True, "method": "header added for the target origin only"}
    if kind != "form_login":
        return {"kind": kind, "ok": False, "error": "unsupported credential kind"}
    login_url = cred.get("login_url") or job.get("login_url") or target + "/login"
    if _origin(login_url) != target:
        return {"kind": kind, "ok": False, "error": "the sign-in page is not on the target origin"}
    page = context.new_page()
    out: dict = {"kind": kind, "url": login_url}
    try:
        page.goto(login_url, wait_until="load")
        try:                                     # the sign-in page is checked like any other page (forms)
            out["inventory"] = page.evaluate(INVENTORY)
            out["page_url"] = page.url
        except Exception:                        # noqa: BLE001
            pass
        user_sel = cred.get("username_selector") or "input[type=email], input[name*=user i], input[name*=email i], input[type=text]"
        pass_sel = cred.get("password_selector") or "input[type=password]"
        page.locator(user_sel).first.fill(str(cred.get("username", "")))
        page.locator(pass_sel).first.fill(str(cred.get("password", "")))
        submit = cred.get("submit_selector") or "button[type=submit], input[type=submit], form button"
        with page.expect_navigation(wait_until="load", timeout=int(job.get("page_timeout_ms", 15000))):
            page.locator(submit).first.click()
        out["final_url"] = page.url
        ok_sel = cred.get("success_selector")
        if ok_sel:
            out["ok"] = page.locator(ok_sel).count() > 0
        else:
            # no success marker: failed only if we are still on the sign-in page with its password field (an account
            # page may have a "change password" field of its own: blind benchmark, round 4)
            from urllib.parse import urlsplit as _u
            still_there = _u(page.url).path.rstrip("/") == _u(login_url).path.rstrip("/")
            out["ok"] = not (still_there and page.locator("input[type=password]").count() > 0)
        out.update(_screenshot(page, 900, job, out_dir, secrets))
    except Exception as exc:                                   # noqa: BLE001 - reported
        out["ok"] = False
        out["error"] = f"{exc.__class__.__name__}: {str(exc).splitlines()[0][:200] if str(exc) else ''}"
    finally:
        page.close()
    return out


DB_ERRORS = re.compile(r"(SQL syntax.*MySQL|Warning.*mysql_|PostgreSQL.*ERROR|ERROR:\s+syntax error at or near|"
                       r"unterminated quoted string|SQLite3?::|sqlite3\.OperationalError|ORA-\d{5}|"
                       r"Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark|SQLSTATE\[)", re.I)


def _probe_targets(pages: list, origin: str) -> list[tuple[str, str]]:
    """(url, parameter) pairs from the signed-in pages: their own query parameters and their GET forms' fields."""
    from urllib.parse import parse_qsl, urlsplit
    out, kinds = [], set()
    for p in pages:
        url = p.get("final_url") or p.get("url") or ""
        if _origin(url) != origin.lower():
            continue
        for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)[:3]:
            key = (_pattern(url), name)
            if key not in kinds:
                kinds.add(key)
                out.append((url, name))
        for form in ((p.get("inventory") or {}).get("forms") or [])[:5]:
            if form.get("method") != "get" or _origin(form.get("action") or url) != origin.lower():
                continue
            for i in (form.get("inputs") or [])[:3]:
                if i.get("name") and i.get("type") in ("text", "search", "email", "url", "number", "textarea", ""):
                    key = (_pattern(form.get("action") or url), i["name"])
                    if key not in kinds:
                        kinds.add(key)
                        out.append((form.get("action") or url, i["name"]))
    return [(u, n) for u, n in out if not SKIP_LINK.search(u)][:12]


def _probe_inputs(context, pages: list, job: dict, deadline: float) -> list[dict]:
    """Harmless markers in signed-in pages' GET parameters (review SR-03): HTML metacharacters that must come back
    encoded, and one quote that must not produce a database error. Only GET navigations, like the crawl."""
    import secrets as _s
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
    out = []
    page = context.new_page()
    try:
        for url, name in _probe_targets(pages, job["target_origin"]):
            if time.monotonic() > deadline:
                break
            p = urlsplit(url)
            params = dict(parse_qsl(p.query, keep_blank_values=True))
            tok = "wc" + _s.token_hex(4)
            for kind, value in (("reflection", f'{tok}"><{tok}>'), ("sql", (params.get(name) or "1") + "'")):
                probe = urlunsplit((p.scheme, p.netloc, p.path or "/", urlencode({**params, name: value}), ""))
                rec = {"url": url, "param": name, "kind": kind}
                try:
                    page.goto(probe, wait_until="load")
                    if kind == "reflection":
                        rec["hit"] = bool(page.evaluate("(t) => !!document.querySelector(t)", tok))
                    else:
                        m = DB_ERRORS.search(page.content()[:200_000])
                        rec["hit"], rec["evidence"] = bool(m), (m.group(0)[:120] if m else None)
                except Exception as exc:                       # noqa: BLE001 - recorded
                    rec["error"] = exc.__class__.__name__
                out.append(rec)
    finally:
        page.close()
    return out


def _restricted(context, job: dict, path: str) -> dict:
    """Visit a path this credential must not reach; record what came back (decided by the parent)."""
    url = job["target_origin"].rstrip("/") + path
    page = context.new_page()
    try:
        r = page.goto(url, wait_until="load")
        body = (page.evaluate("() => document.body ? document.body.innerText.slice(0, 2000) : ''") or "")
        return {"path": path, "status": r.status if r else None, "final_url": page.url,
                "password_field": page.locator("input[type=password]").count() > 0, "text": body[:300]}
    except Exception as exc:                                   # noqa: BLE001
        return {"path": path, "error": f"{exc.__class__.__name__}"}
    finally:
        page.close()


def _page_probes(context, urls: list[str], origin: str | None) -> list[dict]:
    """From inside a page, try to fetch each URL: forbidden destinations must fail through the proxy."""
    page = context.new_page()
    out = []
    try:
        if origin:
            try:
                page.goto(origin, wait_until="load")
            except Exception:                                  # noqa: BLE001
                pass
        for u in urls:
            res = page.evaluate("""async (u) => {
                try { const r = await fetch(u, {mode: 'no-cors', cache: 'no-store'}); return {ok: true, type: r.type}; }
                catch (e) { return {ok: false, error: String(e).slice(0, 200)}; } }""", u)
            out.append({"url": u, **res})
    finally:
        page.close()
    return out


if __name__ == "__main__":
    raise SystemExit(run(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None))
