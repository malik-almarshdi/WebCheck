"""Extended scan engines run by scan workers after the HTTP scan (Phases 5–9).

Order: open the credential (vault, worker only) → isolated browser run (sign-in, pages, forms, cookies,
restricted paths) → API tests from the OpenAPI document → front-end asset audit → evidence saved → checks
appended and the summary recomputed. Every phase records what it did or why it was skipped, so a report never
implies a test ran when it did not.

Gates:
* ``WEBCHECK_BROWSER_TESTING=off`` (default): no browser runs; the check is reported as skipped.
* ``local``: only loopback targets (synthetic local fixtures and the demo app), never in production.
* ``authorized`` (production readiness): real websites, each only with an approved authorisation from its owner,
  checked when the run starts (``webcheck/browser_authorizations.py``): exactly the registered scope under the
  production egress rules, intrusive browser probes only when separately authorised, every decision audited.
* API tests and safe probes go through the SSRF-safe HTTP client like the rest of the scan; data-changing
  API operations run only if the website's test profile allows them (admin, audited).
"""
from __future__ import annotations

import ipaddress
import logging
from urllib.parse import parse_qsl, urlsplit

from scanner import catalogue
from scanner.findings import CheckResult, append_checks

log = logging.getLogger("webcheck.engines")


def _skipped(check_id: str, why: str) -> CheckResult:
    d = catalogue.describe(check_id)
    return CheckResult(check_id, d["name"], d["category"], "skipped", why, [])


def _redact_all(value, secrets):
    """Credential values removed from every string in the result, dictionary keys included (R2-02)."""
    from webcheck.evidence import redact_text
    if isinstance(value, dict):
        return {(redact_text(k, secrets) if isinstance(k, str) else k): _redact_all(v, secrets)
                for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_all(v, secrets) for v in value]
    if isinstance(value, str):
        return redact_text(value, secrets)
    return value


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class CredentialRefused(Exception):
    pass


REPORT_OPERATIONS = 200


def api_report_meta(exchange: dict, spec_url, unsafe_allowed: bool) -> dict:
    """What the report shows about the API run. ``operations_not_listed`` here is every documented operation
    the report does not list (past the first REPORT_OPERATIONS records, or never recorded one by one because the
    specification was huge); the exchange log's ``operations_unread_not_listed`` counts only the latter."""
    ops = exchange.get("operations") or []
    documented = exchange.get("operations_documented", len(ops))
    return {"spec_url": spec_url, "requests": len(exchange.get("requests") or []),
            "skipped_unsafe": exchange.get("skipped_unsafe", 0), "unsafe_allowed": unsafe_allowed,
            "operations_documented": documented,
            "operations_executed": sum(1 for o in ops if o.get("executed")),
            "operations": ops[:REPORT_OPERATIONS],
            "operations_not_listed": max(0, documented - min(len(ops), REPORT_OPERATIONS))}


def credential_refusal(opened: dict, origin: str, settings) -> str | None:
    """Why a credential must not be used on this scan's authorised origin, or None (security review SEC-01/02).

    The origin sealed with the secret must be the website's origin exactly, so moving a website to another host,
    or attaching the credential to another website, never sends it there. Over plain HTTP a credential travels in
    clear text, so it is used only on loopback, outside production."""
    from webcheck.vault import VaultError, normalize_origin
    bound = opened.get("origin")
    if not bound:
        return ("This credential was stored before credentials were bound to an origin, so it is not used. "
                "Rotate it (re-enter the secret) with the website's origin.")
    try:
        if normalize_origin(str(bound)) != normalize_origin(origin):
            return (f"This credential is bound to {normalize_origin(str(bound))}, not to this website's origin "
                    f"({normalize_origin(origin)}), so it was not used.")
    except VaultError:
        return "This credential's origin could not be read, so it was not used."
    host = (urlsplit(origin).hostname or "").lower()
    loopback = host in ("localhost", "::1") or host.startswith("127.")
    if origin.lower().startswith("http://") and (getattr(settings, "is_production", False) or not loopback):
        return ("The website is served over plain HTTP, where a credential would travel in clear text; credentials "
                "are used over HTTP only on loopback during development.")
    return None


class ExtendedEngine:
    def __init__(self, db, settings, *, runner=None, keys=None, evidence=None, client_factory=None,
                 embedded: bool = False):
        from webcheck.evidence import EvidenceWriter
        self.db, self.settings = db, settings
        self.embedded = embedded            # scan workers inside the web process (development only)
        self._runner, self._keys = runner, keys
        self.evidence = evidence or EvidenceWriter(db)
        self.client_factory = client_factory

    # -- dependencies, created on first use ------------------------------------------------------------
    def runner(self):
        if self._runner is None:
            from webcheck.browser.runner import BrowserRunner
            self._runner = BrowserRunner()
        return self._runner

    def opener(self):
        from webcheck import vault
        from webcheck.credentials import CredentialOpener
        if self._keys is None:
            if self.embedded and self.settings.is_production:
                # the web process holds public keys only (Phase 4): credentials are opened by separate workers
                raise vault.VaultUnavailable("credentials are opened only by separate scan workers in production "
                                             "(python -m webcheck worker)")
            self._keys = vault.load_keys(self.settings.vault_key_dir, private=True,
                                         production=self.settings.is_production,
                                         current=self.settings.vault_current_key)
        return CredentialOpener(self.db, self._keys)

    def client(self):
        if self.client_factory:
            return self.client_factory()
        from scanner.http_client import SafeHttpClient
        return SafeHttpClient()

    # -- the run ---------------------------------------------------------------------------------------
    def wanted(self, options) -> bool:
        return bool(options.browser or options.api_spec_url or options.credential_id or options.security_probes)

    def extend(self, scan_id: str, options, result: dict, stop=None) -> dict:
        if not self.wanted(options) or result.get("cancelled") or not result.get("site_up", result.get("site_reachable")):
            return result
        from scanner.api_tests import origin_of
        target = result.get("final_url") or result.get("target_url")
        # Review R2-01: the authorised origin is the registered website's, never where its pages redirect to
        authorised = options.site_url or result.get("target_url") or target
        parts = urlsplit(authorised)
        # review NR-09: normalised (lower case, no default port, no user info, no trailing dot), the same form as
        # the recorded authorisations and the browser's own addresses, so the origin checks match exactly
        from webcheck.browser_authorizations import origin_of_url
        origin = origin_of_url(authorised) or f"{parts.scheme}://{parts.netloc}"
        host = (parts.hostname or "").lower().rstrip(".")
        left = origin_of(target) != origin_of(authorised)
        checks: list[CheckResult] = []
        meta: dict = {"browser": None, "api": None, "assets": None, "credential": None,
                      "authorised_origin": origin}
        opened, secrets = None, []
        if options.credential_id and left:
            why = (f"The website redirected to another origin ({urlsplit(target).scheme}://{urlsplit(target).netloc}); "
                   f"credentials are only ever used on {origin}, so they were not used.")
            meta["credential"] = {"opened": False, "reason": why}
            checks.append(_skipped("authentication", why))
        elif options.credential_id:
            try:
                opened = self.opener().open(options.credential_id, options.project_id, scan_id=scan_id)
                secrets = [str(v) for k, v in opened.items() if k != "kind" and isinstance(v, str) and len(v) >= 4
                           and k in ("password", "token", "value", "username")]
                refusal = credential_refusal(opened, origin, self.settings)
                if refusal:
                    from webcheck.credentials import CredentialOpener as _Opener
                    _Opener.forget(opened)
                    opened, secrets = None, []
                    raise CredentialRefused(refusal)
                meta["credential"] = {"kind": opened["kind"], "opened": True}
            except CredentialRefused as exc:
                meta["credential"] = {"opened": False, "reason": str(exc)}
                from scanner.findings import HIGH, Finding
                checks.append(CheckResult("authentication", "Sign-in with the configured credential", "Security",
                                          "failed", "Credential not used", [Finding(
                                              "authentication", "Credential not used for this origin", "Security",
                                              HIGH, target, str(exc),
                                              "Store the credential for this website's origin (a new credential, or "
                                              "a rotation that re-enters the secret).")]))
            except Exception as exc:                          # noqa: BLE001 - reported as a failed check
                meta["credential"] = {"opened": False, "error": exc.__class__.__name__}
                from scanner.findings import HIGH, Finding
                checks.append(CheckResult("authentication", "Sign-in with the configured credential", "Security",
                                          "failed", "Credential unavailable", [Finding(
                                              "authentication", "Credential could not be opened", "Security", HIGH,
                                              target, f"The test credential could not be used ({exc}).",
                                              "Check the credential exists in this project and the worker has the "
                                              "vault's private key.")]))
        try:
            inventories = []
            if options.browser:
                inventories = self._browser(scan_id, options, result, target, origin, host, opened, secrets,
                                            checks, meta)
            if options.api_spec_url and not (stop and stop.is_set()):
                self._api(scan_id, options, origin, opened, secrets, checks, meta, stop)
            if not (stop and stop.is_set()):
                self._assets(scan_id, target, inventories, checks, meta, secrets)
            login_url = options.login_url or (opened or {}).get("login_url")
            if options.rate_limit_probe and options.probes_withheld is not None:
                checks.append(_skipped("login_rate_limit", options.probes_withheld))
            if options.rate_limit_probe and options.probes_withheld is None and login_url and not (stop and stop.is_set()):
                from scanner.api_tests import origin_of
                from scanner.security_extra import check_login_rate_limit
                if origin_of(login_url) == origin_of(origin + "/"):      # last: a lock-out must not hurt the rest
                    checks.append(check_login_rate_limit(self.client, login_url))
        finally:
            if opened is not None:
                from webcheck.credentials import CredentialOpener
                CredentialOpener.forget(opened)
        append_checks(result, checks)
        result["coverage"] = catalogue.coverage(result["checks"])
        result["extended"] = meta
        result["methodology"] = ("Testing practices aligned with ISTQB principles and OWASP security guidance. "
                                 "WebCheck is not certified by ISTQB or OWASP.")
        if secrets:                         # P5R-06 / R2-02: a page may echo a credential value anywhere
            redacted = _redact_all(result, secrets)
            result.clear()
            result.update(redacted)
        return result

    def _browser(self, scan_id, options, result, target, origin, host, opened, secrets, checks, meta) -> list:
        from scanner import browser_checks as bc
        mode = getattr(self.settings, "browser_testing", "off")
        auth = None
        if mode == "authorized":
            # the target owner's authorisation, checked now (when the run starts), audited either way
            from webcheck.browser_authorizations import check_run
            auth = check_run(self.db, options.website_id, options.site_url or origin, scan_id)
            why = None if auth.allowed else auth.reason
        elif mode != "local":
            why = "Browser testing is turned off on this server (WEBCHECK_BROWSER_TESTING=off)."
        elif self.settings.is_production or not _loopback(host):
            why = ("Browser testing is limited to local test targets on this server "
                   "(WEBCHECK_BROWSER_TESTING=local).")
        else:
            why = None
        if why is None:
            problem = self.runner().available()
            why = f"The isolated browser is not available on this worker: {problem}" if problem else None
        if why:
            meta["browser"] = {"ran": False, "reason": why}
            checks.append(_skipped("browser_navigation", why))
            return []
        from webcheck.browser.proxy import EgressPolicy
        port = urlsplit(origin).port or (443 if origin.startswith("https") else 80)
        intrusive = bool(options.security_probes) and options.probes_withheld is None
        if auth is None:                                # local synthetic fixtures (development)
            policy = EgressPolicy(scope=(host,), third_party="block", dev_loopback={host: {port}}, production=False)
        else:
            # exactly the registered scope, under the production egress rules; private hosts only through an
            # approved internal target of this project; the loopback allowance only for lab tests outside
            # production
            from webcheck.egress import TargetService
            targets = tuple(TargetService(self.db).approved_for(options.project_id)) if options.project_id else ()
            lab = (not self.settings.is_production) and _loopback(host)
            policy = EgressPolicy(scope=auth.scope, third_party=auth.third_party, targets=targets,
                                  dev_loopback={host: {port}} if lab else {}, production=not lab)
            intrusive = intrusive and auth.intrusive_allowed      # condition 4: separately authorised
        from scanner.api_tests import origin_of
        pages = [p["url"] for p in result.get("pages", []) if isinstance(p, dict) and p.get("url")
                 and origin_of(p["url"]) == origin_of(origin)][:options.max_pages]      # R2-01
        start = [origin + "/"] + [u for u in pages if u.rstrip("/") != origin]       # signed in, start at home
        job = {"pages": start, "crawl": True, "responsive": True, "probe_inputs": intrusive,
               "max_pages": min(40, max(options.max_pages, 30)), "page_timeout_ms": 15000,
               "total_seconds": 150, "screenshots": True, "html": True, "secrets": [],
               "target_origin": origin, "login_url": options.login_url,
               "restricted_paths": list(options.restricted_paths) if opened else []}
        extra_ca = getattr(self.settings, "extra_ca_file", None)
        if extra_ca:                                  # the lab's CA: the browser checks certificates against it too
            try:
                with open(extra_ca, encoding="ascii") as f:
                    job["trusted_ca_pem"] = f.read(20_001)
            except (OSError, UnicodeDecodeError) as exc:
                log.warning("extra CA not readable", extra={"event": "extra_ca", "error": exc.__class__.__name__})
        secret_input = {k: str(v) for k, v in opened.items()} if opened else None
        rr = self.runner().run(job, policy, secret_input=secret_input)
        data = rr.data or {}
        meta["browser"] = {"ran": True, "ok": rr.ok, "timed_out": rr.timed_out, "seconds": rr.seconds,
                           "pages": len(data.get("pages") or []), "browser": str(data.get("browser", ""))[:40],
                           "egress": rr.egress, "error": str(data.get("error", ""))[:300] or None,
                           "trusted_ca": str(data.get("trusted_ca"))[:60] if data.get("trusted_ca") else None,
                           "mode": mode, "intrusive_probes": intrusive}
        if auth is not None:
            meta["browser"]["authorization"] = {"id": auth.authorization_id, "scope": list(auth.scope),
                                                "third_party": auth.third_party, "expires_at": auth.expires_at}
        resp = bc.responsive(data)
        checks += [bc.navigation(data), bc.console(data), bc.network(data), *bc.forms(data),
                   *([resp] if resp else []), *bc.input_probes(data), *bc.script_signals(data),
                   *bc.object_access(data, standard_account=options.standard_account),
                   *bc.authentication(data, origin + "/", opened and opened.get("kind")),
                   *bc.access_control(data, origin + "/", options.login_url)]
        if intrusive:
            checks += self._app_request_probes(data, origin, result)
        self._save_browser_evidence(scan_id, data, rr, secrets)
        return [{**p["inventory"], "_page": str(p.get("url"))[:500]} for p in data.get("pages") or []
                if isinstance(p, dict) and isinstance(p.get("inventory"), dict)]

    def _app_request_probes(self, data, origin, result) -> list:
        """The HTTP probes again, on URLs only the browser saw (QA phase): the app's own GET API calls with query
        parameters and links that appeared once a single-page app had rendered (Juice Shop's product search
        and its /redirect links; the HTTP crawl saw one page). Requests are sent without credentials."""
        from scanner.api_tests import origin_of
        from scanner.security_extra import (check_boolean_sqli, check_db_errors, check_open_redirect,
                                            check_reflection)
        crawled = {(u.get("url") if isinstance(u, dict) else u) for u in (result.get("pages") or [])}
        seen, urls = set(), []
        candidates = [c.get("url") for c in data.get("api_calls") or [] if isinstance(c, dict) and c.get("method") == "GET"]
        for p in data.get("pages") or []:
            if isinstance(p, dict):
                candidates += [u for u in p.get("links") or [] if isinstance(u, str)]
        for u in candidates:
            if not isinstance(u, str) or "?" not in u.split("#", 1)[0] or "/socket.io/" in u:
                continue
            u = u.split("#", 1)[0]
            if origin_of(u) != origin_of(origin + "/") or u in crawled:
                continue
            p = urlsplit(u)
            key = (p.path, tuple(sorted(k for k, _ in parse_qsl(p.query))))
            if key in seen:
                continue
            seen.add(key)
            urls.append(u)
            if len(urls) >= 12:
                break
        if not urls:
            return []
        client = self.client()
        sql = check_db_errors(client, urls)
        found = (sql.findings + list(getattr(sql, "extra", []) or []) + check_boolean_sqli(client, urls).findings +
                 check_reflection(client, urls).findings + check_open_redirect(client, urls).findings)
        from scanner.findings import status_from_findings
        return [CheckResult("app_requests", "Probes on the app's own requests", "Security",
                            status_from_findings(found), f"{len(urls)} URL(s) seen only in the browser probed", found, tested=len(urls))]

    def _save_browser_evidence(self, scan_id, data, rr, secrets):
        files = rr.files or {}
        saved = 0
        for p in data.get("pages") or []:
            if not isinstance(p, dict) or saved >= 40:
                continue
            for key, kind in (("screenshot", "screenshot"), ("html", "html")):
                name = p.get(key)
                if isinstance(name, str) and name in files:
                    path = urlsplit(str(p.get("url"))).path.strip("/").replace("/", " ") or "home page"
                    self._add(scan_id, kind, f"{kind} - {path[:150]}", files[name], secrets)
                    saved += 1
        login = data.get("login") if isinstance(data.get("login"), dict) else {}
        if isinstance(login.get("screenshot"), str) and login["screenshot"] in files:
            self._add(scan_id, "screenshot", "after sign-in", files[login["screenshot"]], secrets)
        self._add(scan_id, "console", "browser console and page errors",
                  [{"url": p.get("url"), "console": p.get("console"), "page_errors": p.get("page_errors")}
                   for p in data.get("pages") or [] if isinstance(p, dict)], secrets)
        self._add(scan_id, "network", "browser network - failed requests and egress decisions",
                  {"pages": [{"url": p.get("url"), "failed": p.get("failed_requests"), "errors": p.get("http_errors")}
                             for p in data.get("pages") or [] if isinstance(p, dict)],
                   "egress": rr.egress, "cookies": data.get("cookies")}, secrets)

    def _add(self, scan_id, kind, name, data, secrets):
        try:
            self.evidence.add(scan_id, kind, name, data, secrets=secrets)
        except Exception as exc:                              # noqa: BLE001 - evidence is best effort, logged
            log.warning("evidence not saved", extra={"event": "evidence_failed", "scan_id": scan_id,
                                                      "kind": kind, "error": exc.__class__.__name__})

    def _api(self, scan_id, options, origin, opened, secrets, checks, meta, stop):
        import base64
        from scanner.api_tests import run_api_tests
        headers = {}
        if opened:
            kind = opened.get("kind")
            if kind == "bearer_token":
                headers["Authorization"] = f"Bearer {opened['token']}"
            elif kind == "header":
                headers[str(opened["name"])] = str(opened["value"])
            elif kind == "http_basic":
                headers["Authorization"] = "Basic " + base64.b64encode(
                    f"{opened['username']}:{opened['password']}".encode()).decode()
            elif kind == "cookie":
                headers["Cookie"] = f"{opened['name']}={opened['value']}"
        api_checks, exchange = run_api_tests(self.client(), options.api_spec_url, origin, headers,
                                             allow_unsafe=options.allow_unsafe_api, stop=stop,
                                             anon_client=self.client(), examples=dict(options.api_examples),
                                             standard_account=options.standard_account)
        checks += api_checks
        meta["api"] = api_report_meta(exchange, options.api_spec_url, options.allow_unsafe_api)
        self._add(scan_id, "json", "API requests and responses - no credential values", exchange, secrets)

    def _assets(self, scan_id, target, inventories, checks, meta, secrets=()):
        from scanner.assets import audit, inventory_from_html
        if not inventories:
            res = self.client().fetch(target)
            if res.error is None and res.is_html:
                inventories = [inventory_from_html(res.body.decode("utf-8", "replace"), res.final_url or target)]
        if not inventories:
            return
        asset_checks, data = audit(target, inventories)
        checks += asset_checks
        meta["assets"] = data
        self._add(scan_id, "json", "front-end components and third-party hosts", _redact_all(data, list(secrets)),
                  list(secrets))
