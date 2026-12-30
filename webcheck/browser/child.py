"""Runs inside the sandbox (no network but the relay): one browser job, results to the run directory.

Reads ``job.json`` and writes ``results.json`` plus evidence files under ``out/``. The parent treats all
of it as untrusted (``runner.py``). The job never contains credentials in Phase 3; Phase 5 adds login
steps whose secrets are only used to fill fields and are masked in screenshots.

Chromium is hardened: its own sandbox on, non-root, a fresh profile and context, the proxy for every
request including loopback (``<-loopback>``), WebRTC limited to proxied TCP (and there is no UDP route
anyway), QUIC, background networking, component updates, sync, translation and safe-browsing pings off,
service workers blocked, downloads refused, no permissions granted.
"""
from __future__ import annotations

import json
import os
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
            for i, url in enumerate(job.get("pages", [])[: int(job.get("max_pages", 20))]):
                if time.monotonic() > deadline:
                    result["stopped"] = "time limit"
                    break
                result["pages"].append(_visit(context, i, url, job, out_dir, secrets))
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
        if job.get("html", True):
            html = page.content()[:MAX_HTML]
            name = f"page-{i}.html"
            with open(os.path.join(out_dir, name), "w", encoding="utf-8") as f:
                f.write(html)
            rec["html"] = name
        if job.get("screenshots", True):
            rec.update(_screenshot(page, i, job, out_dir, secrets))
    except Exception as exc:                                   # noqa: BLE001 - recorded per page
        rec["error"] = f"{exc.__class__.__name__}: {str(exc).splitlines()[0][:300] if str(exc) else ''}"
    finally:
        page.close()
    return rec


def _screenshot(page, i: int, job: dict, out_dir: str, secrets: list[str]) -> dict:
    """Mask sensitive fields; withhold the screenshot if a registered secret is visible as text."""
    if secrets:
        visible = page.evaluate("""() => document.body ? document.body.innerText : ''""") or ""
        values = page.evaluate("""() => Array.from(document.querySelectorAll('input:not([type=password]),textarea'))
                                   .map(e => e.value)""") or []
        if any(s in visible or any(s in v for v in values) for s in secrets):
            return {"screenshot_withheld": "a registered secret was visible on the page"}
    selectors = ["input[type=password]", "[autocomplete*=password]", "[autocomplete*=cc-]", "[data-webcheck-mask]",
                 *job.get("mask_selectors", [])]
    name = f"shot-{i}.png"
    page.screenshot(path=os.path.join(out_dir, name), full_page=False,
                    mask=[page.locator(sel) for sel in selectors], mask_color="#000000")
    return {"screenshot": name}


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
