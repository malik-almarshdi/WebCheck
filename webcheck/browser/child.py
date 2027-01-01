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
# service workers and shared workers: their requests are not seen by the browser context's routes (review SR-04),
# so pages get neither (the context is also created with service_workers="block")
NO_SERVICE_WORKERS = """(() => {
  try { delete Navigator.prototype.serviceWorker; } catch (e) {}
  if ('serviceWorker' in navigator) {
    try { Object.defineProperty(Navigator.prototype, 'serviceWorker', {get: () => undefined, configurable: false}); }
    catch (e) {}
  }
  try { delete window.SharedWorker; } catch (e) {}
  if ('SharedWorker' in window) {
    try { Object.defineProperty(window, 'SharedWorker', {value: undefined, configurable: false}); } catch (e) {}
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
      hasLabel: !!(e.labels && e.labels.length) || !!e.getAttribute('aria-label') ||
                !!e.getAttribute('aria-labelledby')})),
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
    job["_relay_port"] = relay.port                  # for the sign-in unlock (in memory only)
    if job.get("egress_unlock_token"):
        secrets.append(str(job["egress_unlock_token"]))   # never in any result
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
            deadline = time.monotonic() + float(job.get("total_seconds", 120))
            api_calls: list[dict] = []
            if cred and job.get("target_origin") and cred.get("kind") == "form_login":
                # review SR-17: the password is typed in a context of its own, closed before the egress proxy's
                # sign-in lock is lifted. Closing it cancels anything of the sign-in still in flight (a keep-alive
                # request the target holds open and later redirects elsewhere), which outlives its pages. The crawl
                # context then starts from the signed-in cookies and storage.
                signin_ctx = _new_context(browser, job, api_calls, secrets)
                result["login"] = _authenticate(signin_ctx, job, cred, out_dir, secrets)
                state = None
                if result["login"].get("ok"):
                    try:                                       # review SR-21: IndexedDB too (Firebase keeps sessions there)
                        state = signin_ctx.storage_state(indexed_db=True)
                    except Exception:                          # noqa: BLE001 - signed in without state
                        state = None
                    # review SR-05: a copy of the password a script put in a cookie, local storage or IndexedDB
                    # is not carried to the crawl (where nothing guards it any more)
                    if state is not None:
                        # every secret of the credential (not the user name, an identifier)
                        held = [str(v) for k, v in cred.items()
                                if k in SECRET_FIELDS and k != "username" and isinstance(v, str)]
                        state, dropped, wiped = _without_secret(state, held)
                        if dropped:
                            result["login"]["storage_dropped"] = dropped
                        if wiped:                  # WB-06: say so, rather than a crawl that is silently signed out
                            result["login"]["storage_wiped"] = ("a copy of the credential was found in the signed-in "
                                                                "state outside cookies and storage entries, so none of "
                                                                "the state was carried: the crawl is not signed in")
                closed = False
                try:
                    signin_ctx.close()
                    closed = True
                except Exception:                              # noqa: BLE001
                    pass
                if closed:                           # SR-12: only now may anything but the target be reached
                    unlocked = _egress_unlock(job)
                    if unlocked is not None:
                        result["login"]["egress_unlocked"] = unlocked
                else:                                # review SR-22: fails closed, the run stays on the target
                    result["login"]["egress_unlocked"] = False
                session_init = result["login"].pop("_session_init", None)
                cred = {}                                           # not kept for the rest of the run
                context = _new_context(browser, job, api_calls, secrets, storage_state=state)
                if session_init:
                    context.add_init_script(session_init)
            else:
                context = _new_context(browser, job, api_calls, secrets)
                if cred and job.get("target_origin"):
                    result["login"] = _authenticate(context, job, cred, out_dir, secrets)
                    cred = {}                                       # not kept for the rest of the run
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
                        queue.append(_page_url(link))
            if job.get("probe_inputs") and job.get("target_origin") and time.monotonic() < deadline:
                result["input_probes"] = _probe_inputs(context, result["pages"], job, deadline)
                result["search_probes"] = _probe_search_fields(context, result["pages"], job, deadline)
                result["object_probes"] = _probe_objects(context, api_calls, job, deadline)
            result["api_calls"] = [{k: v for k, v in c.items() if k != "auth_value"} for c in api_calls[:200]]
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


def _hash_route(url: str) -> str:
    """The route of a hash-routed single-page app ("#/search?q=x" → "/search?q=x"), or "" for an ordinary anchor.
    Juice Shop (QA phase) is all hash routes: without this every page was the same page and the crawl stopped."""
    frag = url.split("#", 1)[1] if "#" in url else ""
    frag = frag[1:] if frag.startswith("!") else frag
    return frag if frag.startswith("/") else ""


def _page_url(url: str) -> str:
    """The URL to visit: the fragment is kept only when it is a route."""
    base = url.split("#", 1)[0]
    route = _hash_route(url)
    return base + "#" + route if route else base


def _page_key(url: str) -> str:
    route = _hash_route(url)
    return url.split("#", 1)[0].rstrip("/") + ("#" + route.rstrip("/") if route else "")


_ID_SEGMENT = re.compile(r"^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|\d+)$", re.I)


def _pattern(url: str) -> str:
    """The page's route with ids replaced (/websites/<id>), query names without values: one kind of page."""
    from urllib.parse import parse_qsl, urlsplit
    p = urlsplit(url.split("#", 1)[0])
    path = "/".join("{id}" if _ID_SEGMENT.match(seg) else seg for seg in p.path.split("/"))
    out = path + "?" + "&".join(sorted(k for k, _ in parse_qsl(p.query, keep_blank_values=True)))
    route = _hash_route(url)
    if route:
        r = urlsplit(route)
        out += "#" + "/".join("{id}" if _ID_SEGMENT.match(seg) else seg for seg in r.path.split("/")) + "?" + \
            "&".join(sorted(k for k, _ in parse_qsl(r.query, keep_blank_values=True)))
    return out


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
    return (_same_origin(url, origin) and not SKIP_LINK.search(url) and not SKIP_EXT.search(url.split("#")[0])
            and url.lower().startswith(("http://", "https://")) and "/socket.io/" not in url)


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
    page.on("dialog", lambda d: _dialog(rec, d))
    try:
        response = page.goto(url, wait_until="load")
        _settle(page)
        rec["status"] = response.status if response else None
        if response is not None and response.headers.get("x-webcheck-egress") == "refused":
            rec["egress_refused"] = True                   # the proxy's refusal, not the site's answer
        rec["final_url"] = page.url
        rec["title"] = page.title()[:300]
        rec["links"] = page.eval_on_selector_all("a[href]", "els => els.slice(0, 500).map(e => e.href)")
        if _hash_route(page.url):                  # hash-routed app: its router links are pages too (Angular)
            rec["links"] += [rec["final_url"].split("#", 1)[0] + "#" + r for r in page.eval_on_selector_all(
                "[routerlink]", "els => els.slice(0, 100).map(e => e.getAttribute('routerlink'))") or []
                if isinstance(r, str) and r.startswith("/")]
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


USER_FIELDS = ["input[type=email]", "input[autocomplete=username]", "input[name*=email i]", "input[id*=email i]",
               "input[name*=user i]", "input[id*=user i]", "input[name*=login i]",
               "form:has(input[type=password]) input[type=text]", "input[type=text]"]
SUBMIT_BUTTONS = ["form:has(input[type=password]) [type=submit]", "form:has(input[type=password]) button",
                  "button[type=submit]", "input[type=submit]", "form button"]


def _first_visible(page, selectors: list[str]):
    """The first visible element of the first selector that has one (selectors are in order of preference)."""
    for sel in selectors:
        try:
            loc = page.locator(sel)
            for n in range(min(loc.count(), 10)):
                if loc.nth(n).is_visible():
                    return loc.nth(n)
        except Exception:                                     # noqa: BLE001 - an invalid custom selector
            continue
    return None


def _route_of(url: str) -> str:
    from urllib.parse import urlsplit
    route = _hash_route(url)
    return urlsplit(url).path.rstrip("/") + ("#" + urlsplit(route).path.rstrip("/") if route else "")


def _settle(page, ms: int = 2500) -> None:
    """Give a single-page app time to render after "load" (its links and forms appear later): wait until the
    network has been quiet, at most ``ms``."""
    try:
        page.wait_for_load_state("networkidle", timeout=ms)
    except Exception:                                         # noqa: BLE001 - polling apps never go quiet
        pass


def _dialog(rec: dict, dialog) -> None:
    """A JavaScript dialog (alert/confirm/prompt) the page opened without any action of ours: recorded and
    dismissed. On a page we only loaded, it is a sign of script running from content (stored or DOM XSS)."""
    try:
        _bounded(rec.setdefault("dialogs", []), {"type": dialog.type, "message": (dialog.message or "")[:120]})
        dialog.dismiss()
    except Exception:                                         # noqa: BLE001
        pass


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
    """scheme://host[:port], normalised like webcheck.browser_authorizations.origin_of_url (review NR-09): lower
    case, no default port, no user info, no trailing dot. An unparsable address gives "", which matches nothing."""
    from urllib.parse import urlsplit
    raw = str(url or "").strip()
    if _backslash_in_authority(raw):             # review SR-06: browsers and Python read these differently
        return ""
    try:
        p = urlsplit(raw)
        host, port = (p.hostname or "").lower().rstrip("."), p.port
    except ValueError:
        return ""
    scheme = p.scheme.lower()
    if scheme not in ("http", "https") or not host:
        return ""
    if ":" in host:
        host = f"[{host}]"
    return f"{scheme}://{host}" + (f":{port}" if port and port != (443 if scheme == "https" else 80) else "")


def _backslash_in_authority(url: str) -> bool:
    """For http(s) a browser reads "\\" as "/", so ``https://evil.example\\@app.example/`` is evil.example to
    Chromium but app.example to Python's parser (review SR-06). Any backslash before the path is refused."""
    s = url.lstrip()
    i = s.find("://")
    if i < 0:
        return "\\" in s.split("/", 1)[0]
    rest = s[i + 3:]
    end = min([j for j in (rest.find("/"), rest.find("?"), rest.find("#")) if j >= 0] or [len(rest)])
    return "\\" in rest[:end] or "\\" in s[:i]


MAX_DEPTH = 64                  # deeper values are treated as holding a secret (dropped), not walked (WB-18, WB-22)
MAX_DECODE = 256 * 1024         # longer values are treated as holding a secret (dropped), not decoded (WB-22)
DECODE_BUDGET = 50_000_000      # characters decoded per storage state; beyond, nothing is carried (WB-23)


class _TooDeep(ValueError):
    """Too deep or too large to check: the entry counts as holding a secret."""


class _OverBudget(Exception):
    """The whole state costs too much to check: nothing is carried."""


def _leaves(obj):
    """Every scalar inside obj, without recursion (a hostile page can nest a value thousands of levels deep)."""
    stack = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > MAX_DEPTH:
            raise _TooDeep("nested too deeply")
        if isinstance(cur, dict):
            stack.extend((v, depth + 1) for v in cur.values())
        elif isinstance(cur, list):
            stack.extend((v, depth + 1) for v in cur)
        elif cur is not None and not isinstance(cur, bool):
            yield str(cur)


_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")


def _value_holds(value, secrets: list[str], budget: list[int] | None = None) -> bool:
    """Does this value hold one of the secrets, plainly or decoded? Decodings, also of tokens inside a value (such
    as "Basic <base64>", a query string or a JWT-like "a.b.c"), up to four layers: percent and form encoding, HTML
    entities, JSON (also nested), base64 and base64url, hex. Only values are looked at, never key names (review
    WB-05, WB-06, WB-15). Raises _TooDeep for a value nested beyond MAX_DEPTH or longer than MAX_DECODE, and
    _OverBudget when the shared budget (characters decoded) runs out."""
    import base64
    import binascii
    import html
    from urllib.parse import unquote, unquote_plus
    budget = budget if budget is not None else [DECODE_BUDGET]
    seen: set[str] = set()

    def decodings(text: str):
        out = {unquote(text), unquote_plus(text), html.unescape(text)}
        t = text.strip()
        if t[:1] in "[{\"":
            try:
                parsed = json.loads(t)
            except RecursionError:
                raise _TooDeep("JSON nested too deeply") from None
            except ValueError:
                parsed = None
            if parsed is not None:
                out.update(_leaves(parsed))           # _TooDeep propagates (WB-22)
        for tok in {t, *_TOKEN.findall(t)}:
            if len(tok) < 8:
                continue
            b = tok.replace("-", "+").replace("_", "/").rstrip("=")
            try:
                out.add(base64.b64decode(b + "=" * (-len(b) % 4), validate=True).decode("utf-8"))
            except (binascii.Error, UnicodeDecodeError, ValueError):
                pass
            if len(tok) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", tok):
                try:
                    out.add(bytes.fromhex(tok).decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    pass
        out.discard(text)
        return out

    todo = [(leaf, 0) for leaf in _leaves(value)]
    while todo:
        text, depth = todo.pop()
        if text in seen:
            continue
        seen.add(text)
        if any(sec in text for sec in secrets):
            return True
        if len(text) > MAX_DECODE:
            raise _TooDeep("too large to check")
        if depth < 4:
            budget[0] -= len(text)
            if budget[0] < 0:
                raise _OverBudget("the storage state is too costly to check")
            todo.extend((d, depth + 1) for d in decodings(text))
    return False


# Playwright's storage-state layout: the fields each level may have (anything else is not carried, WB-22), and the
# fields that hold the site's own data (decoded and searched); the others are metadata, searched plainly
_LAYOUT = {
    "cookie": ({"name", "value", "domain", "path", "expires", "httpOnly", "secure", "sameSite", "partitionKey"},
               ("name", "value")),
    "item": ({"name", "value"}, ("name", "value")),
    "origin": ({"origin", "localStorage", "indexedDB"}, ()),
    "db": ({"name", "version", "stores"}, ("name",)),
    "store": ({"name", "autoIncrement", "keyPath", "keyPathArray", "records", "indexes"}, ("name",)),
    "record": ({"key", "keyEncoded", "value", "valueEncoded"}, ("key", "value", "keyEncoded", "valueEncoded")),
}


def _without_secret(state, secrets):
    """The storage state rebuilt with Playwright's known fields only, and without every whole cookie, local-storage
    item and IndexedDB record whose data hold a secret (see _value_holds) or that is too deep or large to check, or
    whose metadata contain a secret plainly. A secret in an origin's, database's or store's own fields, a state too
    costly to check, or any failure carries nothing (fails closed: the crawl starts signed out, and the result says
    so). Returns (state, number dropped, wiped)."""
    secrets = [str(x) for x in ([secrets] if isinstance(secrets, str) else secrets) if x and len(str(x)) >= 4]
    if not secrets:
        return state, 0, False
    dropped = 0
    budget = [DECODE_BUDGET]

    def known(entry, kind) -> dict:
        return {k: v for k, v in entry.items() if k in _LAYOUT[kind][0]} if isinstance(entry, dict) else {}

    def holds(entry: dict, kind) -> bool:
        data = _LAYOUT[kind][1]
        meta = [v for k, v in entry.items() if k not in data and not isinstance(v, (list, dict))]
        if any(str(m) == sec for m in meta for sec in secrets):     # metadata: an exact copy only (WB-18, WB-22)
            return True
        try:
            return _value_holds([entry.get(f) for f in data], secrets, budget)
        except _TooDeep:
            return True

    def keep(items, kind):
        nonlocal dropped
        out = []
        for x in items or []:
            entry = known(x, kind)
            if holds(entry, kind):
                dropped += 1
            else:
                out.append(entry)
        return out
    try:
        out = {"cookies": keep(state.get("cookies"), "cookie"), "origins": []}
        for o in state.get("origins") or []:
            origin = known(o, "origin")
            origin["localStorage"] = keep(o.get("localStorage"), "item")
            if "indexedDB" in o:
                dbs = []
                for d in o.get("indexedDB") or []:
                    db = known(d, "db")
                    stores = []
                    for st in d.get("stores") or []:
                        store = known(st, "store")
                        store["records"] = keep(st.get("records"), "record")
                        if holds({k: v for k, v in store.items() if k != "records"}, "store"):
                            return {"cookies": [], "origins": []}, dropped, True
                        stores.append(store)
                    db["stores"] = stores
                    if holds({k: v for k, v in db.items() if k != "stores"}, "db"):
                        return {"cookies": [], "origins": []}, dropped, True
                    dbs.append(db)
                origin["indexedDB"] = dbs
            if str(origin.get("origin", "")) in secrets:
                return {"cookies": [], "origins": []}, dropped, True
            out["origins"].append(origin)
        return out, dropped, False
    except Exception:                                          # noqa: BLE001 - over budget or anything else
        return {"cookies": [], "origins": []}, dropped, True


def _new_context(browser, job: dict, api_calls: list, secrets: list, storage_state=None):
    context = browser.new_context(service_workers="block", accept_downloads=False, ignore_https_errors=False,
                                  permissions=[], java_script_enabled=True, viewport={"width": 1280, "height": 900},
                                  storage_state=storage_state)
    # Playwright's "block" setting did not stop a registration in testing: remove the API itself before any page
    # script runs (a service worker could intercept the run's request controls)
    context.add_init_script(NO_SERVICE_WORKERS)
    context.set_default_timeout(int(job.get("page_timeout_ms", 15000)))
    if job.get("target_origin"):                  # the app's own API calls (names of auth headers only)
        context.on("request", lambda r: _api_call(api_calls, r, job["target_origin"], secrets))
    return context


def _egress_unlock(job: dict) -> bool | None:
    """Lift the egress proxy's sign-in lock, through the relay, with the one-time token from the job file. None if
    the run has no lock."""
    token, port = job.get("egress_unlock_token"), job.get("_relay_port")
    if not token or not port:
        return None
    try:
        with socket.create_connection(("127.0.0.1", int(port)), 5) as s:
            s.sendall(f"WEBCHECK-UNLOCK /signin HTTP/1.1\r\nX-WebCheck-Token: {token}\r\n\r\n".encode())
            return s.recv(64).startswith(b"HTTP/1.1 200")
    except OSError:
        return False


def _same_origin(url: str, origin: str) -> bool:
    """Both parse, and to the same origin: an unparsable address ("") never matches, not even another one."""
    a = _origin(url)
    return bool(a) and a == _origin(origin)


def _authenticate(context, job: dict, cred: dict, out_dir: str, secrets: list[str]) -> dict:
    """Sign in with the credential. Header-type credentials are added only to requests for the target origin
    (a third-party host on the page never sees them); a form login fills the fields and submits once."""
    import base64
    kind, target = cred.get("kind"), _origin(job["target_origin"])
    if not target:                               # review NR-09: an unparsable target origin matches nothing
        return {"kind": kind, "ok": False, "error": "the target origin is not a valid http(s) origin"}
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
    pages_before = set(context.pages)           # review SR-01: every page opened from here on is closed in finally
    guard_on = [False]                           # read by the WebSocket handler, which cannot be removed
    blocked: list[str] = []

    def _ws(ws):
        # review SR-04: routes do not see WebSockets. Playwright routes sockets only of pages created after this
        # call, so it is made before the sign-in page exists; afterwards every socket connects as usual
        u = ws.url.replace("wss://", "https://", 1).replace("ws://", "http://", 1)
        if guard_on[0] and _origin(u) != target:
            # not connected to its server: the socket never leaves the browser (calling close() from inside this
            # handler blocks the sync API, so it is left unconnected)
            blocked.append(f"WEBSOCKET {_origin(u)}"[:120])
        else:
            ws.connect_to_server()
    context.route_web_socket(lambda _u: True, _ws)
    page = context.new_page()
    out: dict = {"kind": kind, "url": login_url}
    guard = None                                 # the credential guard, once the password is in the form
    popups: list = []                            # windows the sign-in page's scripts open while it is there
    def _popup(p):                               # noqa: E306
        popups.append(p)
    context.on("page", _popup)

    try:
        page.goto(login_url, wait_until="load")
        _settle(page, 5000)                      # a single-page app renders its form after "load"
        if _origin(page.url) != target:
            # review NR-02: the sign-in page redirected to another origin; the credential is bound to the target
            # origin (SEC-01), so nothing is typed there
            out.update(ok=False, error="the sign-in page moved to another origin; the credential was not used")
            return out
        try:                                     # the sign-in page is checked like any other page (forms)
            out["inventory"] = page.evaluate(INVENTORY)
            out["page_url"] = page.url
        except Exception:                        # noqa: BLE001
            pass
        if page.locator("[role=dialog]:visible, dialog[open]").count():
            page.keyboard.press("Escape")        # a welcome or notice dialog covering the form (Juice Shop)
            page.wait_for_timeout(300)
        # each selector in turn, first visible match: a union picked the first text field in the page, which on
        # Juice Shop was the search box, and the first submit button, which was the menu (QA phase)
        user = _first_visible(page, [cred["username_selector"]] if cred.get("username_selector") else USER_FIELDS)
        pw_field = _first_visible(page, [cred.get("password_selector") or "input[type=password]"])
        submit = _first_visible(page, [cred["submit_selector"]] if cred.get("submit_selector") else SUBMIT_BUTTONS)
        if user is None or pw_field is None or submit is None:
            out.update(ok=False, error="sign-in form not found (no visible user name, password or submit control)")
            return out
        if _origin(page.url) != target:          # NR-02: moved while the form was being found
            out.update(ok=False, error="the sign-in page moved to another origin; the credential was not used")
            return out
        def same_origin_submit(route, request):
            # review NR-02 / SR-02: while the credential is in the form, nothing at all goes to another origin: no
            # navigation, form post, fetch or XHR, and no subresource either (an image's address can carry the
            # password as well as a form can). CDN content of the pages seen during sign-in may be missing.
            if _origin(request.url) != target:
                blocked.append(f"{request.method} {_origin(request.url)}"[:120])
                route.abort()
            elif request.method != "GET":
                # re-review RV-01: a 307/308 answer makes the browser re-send the POST body (the password) to wherever
                # it points, and Chromium follows a fulfilled redirect without asking route handlers again. So the
                # request is sent here without following redirects, body-preserving redirects are followed here only
                # within the target origin, and one that leaves it is answered with a refusal instead. 301/302/303
                # are passed on: the browser follows them with a GET without the body
                from urllib.parse import urljoin
                url, resp = request.url, route.fetch(max_redirects=0)
                for _ in range(5):
                    if resp.status not in (307, 308):
                        break
                    nxt = urljoin(url, resp.headers.get("location", ""))
                    if _origin(nxt) != target:
                        blocked.append(f"{request.method} {_origin(nxt)} (redirect {resp.status})"[:120])
                        route.fulfill(status=403, content_type="text/plain",
                                      body="WebCheck: a redirect that would re-send the sign-in to another origin was blocked.")
                        return
                    url, resp = nxt, route.fetch(url=nxt, max_redirects=0)
                if resp.status in (307, 308):
                    # re-review RV-05: still redirecting after 5 hops; passed on, Chromium would follow the rest of the
                    # chain by itself (and could re-send the password elsewhere), so it ends here
                    blocked.append(f"{request.method} {_origin(url)} (too many redirects)"[:120])
                    route.fulfill(status=403, content_type="text/plain",
                                  body="WebCheck: too many redirects of the sign-in; stopped.")
                    return
                route.fulfill(response=resp)
            else:
                route.continue_()
        # review: a pop-up opened by the sign-in page's scripts is another page of the context, and a page route
        # does not see its requests; the guard is therefore installed on the whole context, and it stays until
        # every page that could hold the password (the sign-in page and its pop-ups) is closed (finally, below)
        context.route("**/*", same_origin_submit)
        guard = same_origin_submit
        guard_on[0] = True
        user.fill(str(cred.get("username", "")))
        pw_field.fill(str(cred.get("password", "")))
        before = page.url
        submit.click()
        timeout = int(job.get("page_timeout_ms", 15000))
        try:                                     # a page load, or a single-page app's route change
            page.wait_for_url(lambda u: u != before, timeout=timeout)
        except Exception:                        # noqa: BLE001 - judged below
            pass
        _settle(page, 5000)
        if blocked:
            out["blocked_cross_origin"] = blocked[:10]
        out["final_url"] = page.url
        if _origin(page.url) != target:
            out.update(ok=False, error="the sign-in left the target origin; requests there were blocked")
            out.update(_screenshot(page, 900, job, out_dir, secrets))
            return out
        ok_sel = cred.get("success_selector")
        if ok_sel:
            out["ok"] = page.locator(ok_sel).count() > 0
        else:
            # no success marker: failed only if we are still on the sign-in page (its route, hash routes included)
            # with its password field showing (an account page may have a "change password" field of its own:
            # blind benchmark, round 4)
            out["ok"] = not (_route_of(page.url) == _route_of(login_url)
                             and page.locator("input[type=password]:visible").count() > 0)
        if out.get("ok"):
            # review SR-05: never a value that holds the password (a script could have put it there)
            out["_session_init"] = _carry_session_storage(page, target, [str(cred.get("password") or "")])
        out.update(_screenshot(page, 900, job, out_dir, secrets))
    except Exception as exc:                                   # noqa: BLE001 - reported
        out["ok"] = False
        out["error"] = f"{exc.__class__.__name__}: {str(exc).splitlines()[0][:200] if str(exc) else ''}"
    finally:
        # review SR-01: the guard stays until every page opened since the sign-in began is closed. The sign-in page
        # goes first, so it can open nothing more; then new pages (pop-ups, and pop-ups of pop-ups) are closed as
        # they appear, until none has appeared for a quiet period. Waiting for the page event lets Playwright
        # deliver one that was still on its way, which a plain look at context.pages would miss.
        try:
            page.close()
        except Exception:                        # noqa: BLE001
            pass
        for _ in range(200):                     # at most about a minute, for a page that never stops opening
            extra = [p for p in list(context.pages) + popups if p not in pages_before and not p.is_closed()]
            for p in extra:
                try:
                    p.close()
                except Exception:                # noqa: BLE001 - already closed
                    pass
            try:
                context.wait_for_event("page", timeout=300)
            except Exception:                    # noqa: BLE001 - quiet: no page event for 300 ms
                if not extra:
                    break
        left = [p for p in context.pages if p not in pages_before and not p.is_closed()]
        context.remove_listener("page", _popup)
        if popups:
            out["popups_closed"] = len(popups)
        if left:                                 # fails closed: the guard is kept for the rest of the run
            out["guard_kept"] = (f"{len(left)} page(s) opened during sign-in could not be closed; they are discarded "
                                 "with the sign-in context")
        elif guard is not None:
            # (the egress proxy's sign-in lock, SR-12/SR-13, is lifted by the caller, once this whole context,
            # with anything of the sign-in still in flight, is closed: SR-17)
            guard_on[0] = False
            context.unroute("**/*", guard)
        if blocked:
            out["blocked_cross_origin"] = blocked[:10]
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
        if not _same_origin(url, origin):
            continue
        route_query = urlsplit(_hash_route(url)).query
        for name, _ in (parse_qsl(urlsplit(url).query, keep_blank_values=True)[:3] +
                        parse_qsl(route_query, keep_blank_values=True)[:3]):
            key = (_pattern(url), name)
            if key not in kinds:
                kinds.add(key)
                out.append((url, name))
        for form in ((p.get("inventory") or {}).get("forms") or [])[:5]:
            if form.get("method") != "get" or not _same_origin(form.get("action") or url, origin):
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
            route = urlsplit(_hash_route(url))
            in_route = name in dict(parse_qsl(route.query, keep_blank_values=True)) and \
                name not in dict(parse_qsl(p.query, keep_blank_values=True))
            params = dict(parse_qsl(route.query if in_route else p.query, keep_blank_values=True))
            tok = "wc" + _s.token_hex(4)
            for kind, value in (("reflection", f'{tok}"><{tok}>'), ("attribute", f'{tok}" data-{tok}="1'),
                                ("sql", (params.get(name) or "1") + "'")):
                if in_route:                         # a hash route's parameter: the app reads it in the page
                    probe = urlunsplit((p.scheme, p.netloc, p.path or "/", p.query,
                                        route.path + "?" + urlencode({**params, name: value})))
                else:
                    probe = urlunsplit((p.scheme, p.netloc, p.path or "/", urlencode({**params, name: value}), ""))
                rec = {"url": url, "param": name, "kind": kind}
                try:
                    page.goto(probe, wait_until="load")
                    if in_route:
                        _settle(page)
                    if kind == "reflection":
                        rec["hit"] = bool(page.evaluate("(t) => !!document.querySelector(t)", tok))
                    elif kind == "attribute":          # the quote closed an attribute: a new one appeared
                        rec["hit"] = bool(page.evaluate("(t) => !!document.querySelector('[data-' + t + ']')", tok))
                    else:
                        m = DB_ERRORS.search(page.content()[:200_000])
                        rec["hit"], rec["evidence"] = bool(m), (m.group(0)[:120] if m else None)
                except Exception as exc:                       # noqa: BLE001 - recorded
                    rec["error"] = exc.__class__.__name__
                out.append(rec)
    finally:
        page.close()
    return out


AUTH_HEADERS = ("authorization", "x-api-key", "x-auth-token", "x-access-token")
_NUMERIC_TAIL = re.compile(r"^(.*/)(\d{1,9})/?$")


def _api_call(calls: list, request, origin: str, secrets: list) -> None:
    """The app's own fetch/XHR calls to its origin (QA phase: a single-page app's data lives behind them). Only
    the names of authentication headers are kept in the results; their value stays in memory for replaying this
    session's own GET requests to the same origin, and is added to the redaction list."""
    try:
        if request.resource_type not in ("xhr", "fetch") or not _same_origin(request.url, origin) or \
                "/socket.io/" in request.url or len(calls) >= 400:
            return
        hdrs = request.headers
        auth = {k: v for k, v in hdrs.items() if k.lower() in AUTH_HEADERS}
        for v in auth.values():
            if len(v) >= 8 and v not in secrets:
                secrets.append(v)
        calls.append({"url": request.url[:500], "method": request.method, "auth_headers": sorted(auth),
                      "auth_value": auth})
    except Exception:                                          # noqa: BLE001
        pass


def _carry_session_storage(page, origin: str, never: list[str] | None = None) -> str | None:
    """Session storage set at sign-in (Juice Shop keeps the basket id there) is per tab; the crawl opens a tab per
    page, so it is copied into each new tab of the target origin before the app's scripts run. Without it every
    page reported the app's own error about a missing basket (QA phase)."""
    try:
        items = json.loads(page.evaluate("() => JSON.stringify(Object.assign({}, window.sessionStorage))") or "{}")
        bad = [s for s in (never or []) if len(s) >= 4]
        items = {k: v for k, v in items.items() if not any(s in str(k) or s in str(v) for s in bad)}
        data = json.dumps(items)
        if data != "{}" and len(data) < 20_000:        # the init script for the crawl's context (or None)
            return ("(() => { if (location.origin !== " + json.dumps(origin.rstrip("/")) + ") return;"
                    " const s = " + data + "; for (const k in s) { if (sessionStorage.getItem(k) === "
                    "null) sessionStorage.setItem(k, s[k]); } })()")
    except Exception:                                          # noqa: BLE001
        pass
    return None


# real search fields only (independent review QA-02: "any text field outside a form" reached chat and comment
# boxes): by type, role, name, label or placeholder, or a text field inside a container named for search
SEARCH_FIELD = ("input[type=search], [role=searchbox], input[name*=search i], input[name=q], "
                "input[aria-label*=search i], input[placeholder*=search i], input[id*=search i], "
                "[role=search] input[type=text], [class*=search i] input[type=text], [id*=search i] input[type=text]")


def _probe_search_fields(context, pages: list, job: dict, deadline: float) -> list[dict]:
    """A harmless marker typed into the site's search fields (outside any POST form), then Enter: a field whose text
    becomes markup in the page is DOM-based or reflected XSS. Single-page apps search without a form or a query
    link, so the URL probes never reach these fields (Juice Shop's search, QA phase). Nothing is submitted to a
    POST form; at most 4 pages, one field each."""
    import secrets as _s
    out, done = [], set()
    origin = _origin(job["target_origin"])
    for p in pages[:20]:
        url = p.get("final_url") or p.get("url") or ""
        if len(out) >= 4 or time.monotonic() > deadline:
            break
        if not _same_origin(url, origin) or p.get("error"):
            continue
        kind = _pattern(url).split("#", 1)[0]
        if kind in done:
            continue
        page = context.new_page()
        rec: dict = {"url": url, "blocked_writes": 0}
        page.on("dialog", lambda d, rec=rec: _dialog(rec, d))

        def no_writes(route, request, rec=rec):         # QA-02: the probe never lets the page send a change
            if request.method not in ("GET", "HEAD", "OPTIONS"):
                rec["blocked_writes"] += 1
                route.abort()
            else:
                route.continue_()
        page.route("**/*", no_writes)
        try:
            page.goto(url, wait_until="load")
            _settle(page)
            field = None
            loc = page.locator(SEARCH_FIELD)
            for n in range(min(loc.count(), 6)):
                el = loc.nth(n)
                inside_post = el.evaluate("e => !!(e.form && (e.form.method || '').toLowerCase() === 'post')")
                if not inside_post and el.is_enabled() and el.get_attribute("type") not in ("password", "hidden"):
                    field = el
                    break
            if field is None:
                page.close()
                continue
            done.add(kind)
            tok = "wc" + _s.token_hex(4)
            if not field.is_visible():               # a search box that opens from an icon (Juice Shop)
                opener = page.locator("[aria-label*=search i]:not(input), button:has-text('search')")
                if opener.count():
                    try:
                        opener.first.click(timeout=3000)
                    except Exception:                  # noqa: BLE001
                        pass
            field.fill(f'{tok}"><{tok}>', force=True)
            field.press("Enter")
            try:                                   # results render after the app's own request: wait for them
                page.wait_for_function("(t) => !!document.querySelector(t)", arg=tok, timeout=6000)
            except Exception:                      # noqa: BLE001 - not rendered as markup
                pass
            rec.update(field=(field.get_attribute("name") or field.get_attribute("aria-label") or "")[:80],
                       after=page.url[:500],
                       hit=bool(page.evaluate("(t) => !!document.querySelector(t)", tok)))
        except Exception as exc:                       # noqa: BLE001 - recorded
            rec["error"] = exc.__class__.__name__
        finally:
            page.close()
        out.append(rec)
    return out


OWNER_KEYS = re.compile(r"^(user_?id|userid|owner(_?id)?|account_?id|customer_?id|member_?id|created_?by)$", re.I)


def _owner(value):
    """An owner field of a JSON object (top level or under "data"), if there is one."""
    for obj in (value, value.get("data") if isinstance(value, dict) else None):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if OWNER_KEYS.match(str(k)) and isinstance(v, (int, str)):
                    return f"{k}={v}"
    return None


_FETCH = """async ([u, h, anon]) => {
  try {
    const r = await fetch(u, anon ? {credentials: 'omit', cache: 'no-store'} : {headers: h, credentials: 'include', cache: 'no-store'});
    const t = (await r.text()).slice(0, 50000);
    return [r.status, r.headers.get('content-type') || '', t];
  } catch (e) { return [0, '', String(e).slice(0, 100)]; }
}"""


def _probe_objects(context, calls: list, job: dict, deadline: float) -> list[dict]:
    """Object-level authorisation (IDOR) for the app's own GET calls that end in a numeric id (/rest/basket/6):
    the same request, with this session's own credentials, for the neighbouring ids; and once more without any
    credentials. A neighbour that answers with JSON to us but not to an anonymous request is a candidate; when
    both objects name an owner and the owners differ, another user's object was read. GET only, at most 4 kinds
    of URL and 2 neighbours each; the answers' bodies are not kept."""
    import json as _json
    out, kinds = [], set()
    page = anon = anon_ctx = None
    try:
        for c in calls:
            if len(kinds) >= 4 or time.monotonic() > deadline:
                break
            m = _NUMERIC_TAIL.match(c["url"].split("?", 1)[0].split("#", 1)[0])
            if c["method"] != "GET" or not m or m.group(1) in kinds:
                continue
            kinds.add(m.group(1))
            if page is None:
                page = context.new_page()
                page.goto(job["target_origin"].rstrip("/") + "/", wait_until="load")
                # independent review QA-03: header credentials are added by a route on the signed-in context, so
                # an "anonymous" fetch there still carried them. A fresh context has no routes and no cookies.
                anon_ctx = context.browser.new_context(service_workers="block", accept_downloads=False)
                anon_ctx.add_init_script(NO_SERVICE_WORKERS)
                anon = anon_ctx.new_page()
                anon.goto(job["target_origin"].rstrip("/") + "/", wait_until="load")
            own_id = int(m.group(2))
            headers = c.get("auth_value") or {}
            st, ct, body = page.evaluate(_FETCH, [c["url"], headers, False])
            rec = {"url": c["url"][:300], "own_status": st, "neighbours": []}
            try:
                own = _json.loads(body) if "json" in ct else None
            except ValueError:
                own = None
            rec["own_owner"] = _owner(own) if own is not None else None
            for nid in [n for n in (own_id - 1, own_id + 1, own_id - 2) if n > 0][:2]:
                url = m.group(1) + str(nid)
                st2, ct2, body2 = page.evaluate(_FETCH, [url, headers, False])
                n = {"url": url, "status": st2, "json": "json" in ct2}
                if st2 == 200 and "json" in ct2:
                    try:
                        val = _json.loads(body2)
                    except ValueError:
                        val = None
                    n["owner"] = _owner(val) if val is not None else None
                    n["empty"] = val in (None, {}, []) or (isinstance(val, dict) and val.get("data") in (None, {}, []))
                    st3, _, _ = anon.evaluate(_FETCH, [url, {}, True])
                    n["anonymous_status"] = st3
                rec["neighbours"].append(n)
            out.append(rec)
    except Exception as exc:                                   # noqa: BLE001 - recorded
        out.append({"error": exc.__class__.__name__})
    finally:
        if page is not None:
            page.close()
        if anon_ctx is not None:
            anon_ctx.close()
    return out


def _restricted(context, job: dict, path: str) -> dict:
    """Visit a path this credential must not reach; record what came back (decided by the parent)."""
    url = job["target_origin"].rstrip("/") + path
    page = context.new_page()
    try:
        r = page.goto(url, wait_until="load")
        _settle(page)                            # a client-side guard redirects after load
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
