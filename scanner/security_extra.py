"""HTTP-level security checks beyond headers (Phase 7). Safe and non-destructive by design.

Every probe is a GET or OPTIONS request through the SSRF-safe client (same redirects and pinning rules):

* **Cookie attributes** of what the site sets (Secure on HTTPS, HttpOnly, SameSite).
* **CORS**: an ``Origin`` WebCheck owns (``https://webcheck-cors-probe.invalid``) is sent; a reflected
  origin with credentials, or ``*`` with credentials, is reported.
* **Transport security**: plain HTTP, missing HTTPS redirect, certificate expiry soon (HTTPS targets).
* **Information disclosure**: version banners, stack traces and debug pages in responses.
* **Reflected input (XSS indicators)**: a random marker with HTML metacharacters is added as a query
  parameter; reflected *unescaped* in HTML means the input reaches the page unencoded. No script is
  ever executed and nothing is stored; a person confirms (partial automation).
* **Database errors (SQL injection indicators)**: a single quote added to existing query parameters; known
  database error messages in the response are reported. No data-changing or timing payloads are sent.
"""
from __future__ import annotations

import re
import secrets
import socket
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .findings import HIGH, LOW, MEDIUM, CheckResult, Finding, status_from_findings

CORS_PROBE_ORIGIN = "https://webcheck-cors-probe.invalid"
STACK_TRACE = re.compile(r"(Traceback \(most recent call last\)|at [\w.$]+\([\w.]+\.java:\d+\)|"
                         r"Exception in thread|System\.[A-Za-z.]+Exception|Fatal error: .* on line \d+|"
                         r"Werkzeug Debugger|<title>.*Exception.*</title>|DEBUG = True)", re.I | re.S)
DB_ERRORS = re.compile(r"(SQL syntax.*MySQL|Warning.*mysql_|PostgreSQL.*ERROR|ERROR:\s+syntax error at or near|"
                       r"unterminated quoted string|SQLite3?::|sqlite3\.OperationalError|ORA-\d{5}|"
                       r"Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark|SQLSTATE\[|"
                       r"unrecognized token: |near \"[^\"]{0,40}\": syntax error|OperationalError: |SQLITE_ERROR|"
                       r"quoted string not properly terminated|Unknown column '|You have an error in your SQL)", re.I)
VERSION_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version")


def _cookie_list(headers: dict) -> list[str]:
    raw = [v for k, v in (headers or {}).items() if k.lower() == "set-cookie"]
    out = []
    for v in raw:                                       # requests joins repeated headers with ", "
        out.extend(re.split(r",\s*(?=[A-Za-z0-9_\-]+=)", v))
    return out


def check_cookies(url: str, headers: dict) -> CheckResult:
    findings = []
    https = url.lower().startswith("https://")
    for raw in _cookie_list(headers):
        name = raw.split("=", 1)[0].strip()
        attrs = {a.strip().split("=", 1)[0].lower(): (a.split("=", 1)[1].strip() if "=" in a else True)
                 for a in raw.split(";")[1:]}
        problems = []
        if https and "secure" not in attrs:
            problems.append(("missing Secure", MEDIUM))
        if "httponly" not in attrs:
            problems.append(("missing HttpOnly", LOW))
        same = str(attrs.get("samesite", "")).lower()
        if not same:
            problems.append(("missing SameSite", LOW))
        elif same == "none" and "secure" not in attrs:
            problems.append(("SameSite=None without Secure", MEDIUM))
        for what, sev in problems:
            findings.append(Finding(
                "cookie_attributes", f"Cookie {what}", "Security", sev, url,
                f"The cookie '{name}' is set {what.replace('missing', 'without')}.",
                {"missing Secure": "Add the Secure attribute so the cookie is only sent over HTTPS.",
                 "missing HttpOnly": "Add HttpOnly unless page scripts genuinely need to read the cookie.",
                 "missing SameSite": "Add SameSite=Lax (or Strict) to limit cross-site sending.",
                 "SameSite=None without Secure": "SameSite=None requires Secure."}[what],
                evidence=f"Set-Cookie: {name}=…; {'; '.join(k for k in attrs)}",
                locations=[{"page": url, "where": f"Set-Cookie header for '{name}' (value not recorded)"}]))
    return CheckResult("cookie_attributes", "Cookie attributes", "Security", status_from_findings(findings),
                       f"{len(_cookie_list(headers))} cookie(s) checked", findings, tested=len(_cookie_list(headers)))


def check_cors(client, url: str) -> CheckResult:
    res = client.api_request(url, "GET", extra_headers={"Origin": CORS_PROBE_ORIGIN})
    findings = []
    if res.error is None:
        h = {k.lower(): v for k, v in res.headers.items()}
        acao, creds = h.get("access-control-allow-origin", ""), h.get("access-control-allow-credentials", "")
        if acao == CORS_PROBE_ORIGIN:
            sev = HIGH if creds.lower() == "true" else MEDIUM
            findings.append(Finding(
                "cors", "CORS reflects any origin", "Security", sev, url,
                "The server echoed an arbitrary Origin back in Access-Control-Allow-Origin"
                + (" and allows credentials, so any website can read authenticated responses." if sev == HIGH
                   else ", so any website can read its responses."),
                "Allow only the specific origins that need access; never reflect the request's Origin.",
                evidence=f"Origin: {CORS_PROBE_ORIGIN} → Access-Control-Allow-Origin: {acao}; "
                         f"Allow-Credentials: {creds or 'absent'}"))
        elif acao == "*" and creds.lower() == "true":
            findings.append(Finding("cors", "CORS wildcard with credentials", "Security", MEDIUM, url,
                                    "Access-Control-Allow-Origin is '*' together with Allow-Credentials: true.",
                                    "Use explicit origins when credentials are allowed.", evidence=f"ACAO: {acao}"))
    return CheckResult("cors", "Cross-origin resource sharing", "Security", status_from_findings(findings),
                       "Probed with a foreign Origin" if res.error is None else f"Probe failed: {str(res.error)[:120]}",
                       findings, tested=1 if res.error is None else 0)


def check_transport(client, url: str, first) -> CheckResult:
    """Certificate expiry for HTTPS sites. Plain HTTP is already reported by the "HTTPS in use" check."""
    findings = []
    parts = urlsplit(first.final_url or url)
    if parts.scheme == "http":
        return CheckResult("transport_security", "Transport security (TLS)", "Security", "skipped",
                           "Plain HTTP: see the 'HTTPS in use' check", [])
    days = _certificate_days_left(parts.hostname, parts.port or 443, first)
    if days is not None and days < 21:
        findings.append(Finding("transport_security", "TLS certificate expires soon", "Security",
                                HIGH if days < 7 else MEDIUM, first.final_url,
                                f"The certificate expires in {days} day(s).", "Renew the certificate.",
                                evidence=f"{days} day(s) left"))
    return CheckResult("transport_security", "Transport security (TLS)", "Security",
                       status_from_findings(findings),
                       f"Certificate valid for {days} more day(s)" if days is not None
                       else "Certificate could not be read", findings, tested=0 if days is None else 1)


def _certificate_days_left(host, port, first):
    """Connect to an address that passed the SSRF policy (validated again here, never an unchecked lookup)."""
    try:
        from .url_safety import validate_url
        safe = validate_url(f"https://{host}:{port}/", resolve=True)
        if not safe.addresses:
            return None
        from .pinned_connection import verifying_context
        ctx = verifying_context()
        with socket.create_connection((safe.addresses[0], port), timeout=10) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                not_after = tls.getpeercert().get("notAfter")
        expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        return (expires - datetime.now(timezone.utc)).days
    except Exception:                       # not decidable: no finding (the scan reports TLS errors itself)
        return None


def check_disclosure(url: str, first) -> CheckResult:
    findings = []
    for h in VERSION_HEADERS:
        v = (first.headers or {}).get(h)
        if v and re.search(r"\d", v):
            findings.append(Finding("information_disclosure", f"Software version disclosed ({h})", "Security", LOW,
                                    url, f"The {h} header reveals software and version: '{v[:80]}'.",
                                    "Remove version details from response headers.", evidence=f"{h}: {v[:80]}"))
    body = (first.body or b"")[:200_000].decode("utf-8", "replace")
    m = STACK_TRACE.search(body)
    if m:
        findings.append(Finding("information_disclosure", "Stack trace or debug output in a page", "Security",
                                MEDIUM, url, "A page shows an error trace or debug output.",
                                "Disable debug mode and show generic error pages.",
                                evidence=m.group(0)[:120]))
    return CheckResult("information_disclosure", "Information disclosure", "Security",
                       status_from_findings(findings), "Headers and page content", findings)


def _with_param(url: str, key: str, value: str) -> str:
    """``url`` with parameter ``key`` set to ``value`` (replacing it if present)."""
    p = urlsplit(url)
    q = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True) if k != key] + [(key, value)]
    return urlunsplit((p.scheme, p.netloc, p.path or "/", urlencode(q), ""))


def _probe_targets(pages: list[str]) -> list[tuple[str, str]]:
    """(page, parameter) pairs: each page's own parameters first, then 'q' on pages without any."""
    out, seen = [], set()
    for page in pages:
        names = [k for k, _ in parse_qsl(urlsplit(page).query, keep_blank_values=True)] or ["q"]
        for name in names[:3]:
            key = (urlsplit(page).path, name)
            if key not in seen:
                seen.add(key)
                out.append((page, name))
    return out


SCRIPT_BLOCK = re.compile(r"<script\b[^>]*>(.*?)</script>", re.I | re.S)


class _AttrNames(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.names: set[str] = set()

    def handle_starttag(self, tag, attrs):
        self.names.update(a for a, _ in attrs)

    handle_startendtag = handle_starttag


_IN_TAG = "<[a-zA-Z][^<>]*{}"


def _breaks_attribute(client, page: str, name: str, body: str, token: str) -> bool:
    """The first marker came back inside a tag (QA phase, blind benchmark D02: "<" and ">" were encoded, quotes
    were not, so it was missed). A second marker with each quote then tries to add an attribute of its own: if the
    parsed page has it, the quote closed the attribute. Two more requests at most, only for such parameters."""
    if not re.search(_IN_TAG.format(re.escape(token)), body):
        return False
    for q in ('"', "'"):
        t2 = "wc" + secrets.token_hex(4)
        res = client.fetch(_with_param(page, name, f"{t2}{q} data-{t2}={q}1"))
        if res.error or not res.is_html:
            continue
        parser = _AttrNames()
        try:
            parser.feed(res.body.decode("utf-8", "replace")[:500_000])
        except Exception:                                     # noqa: BLE001 - malformed markup
            continue
        if f"data-{t2}" in parser.names:
            return True
    return False


def check_reflection(client, pages: list[str]) -> CheckResult:
    findings = []
    token = "wc" + secrets.token_hex(4)
    marker = f'{token}\'"><wc{token}>'
    tried = answered = 0                                 # answered: probes that got a response (final verification)
    for page, name in _probe_targets(pages)[:30]:
        res = client.fetch(_with_param(page, name, marker))
        tried += 1
        if res.error or res.status_code is None:
            continue
        answered += 1
        if not res.is_html:
            continue
        body = res.body.decode("utf-8", "replace")
        scripts = " ".join(SCRIPT_BLOCK.findall(body))
        if f"{token}'" in scripts or f'{token}"' in scripts:
            findings.append(Finding(
                "xss_indicators", "Input reflected into a script without escaping", "Security", HIGH, page,
                "A query parameter was copied into an inline script with its quote characters intact, so it can "
                "break out of a JavaScript string. No script was executed; confirm manually.",
                "Encode values for JavaScript (or pass them as data attributes / JSON) before putting them in a script.",
                evidence=f"Sent {name}={marker!r}; found {token}' unescaped inside <script>",
                locations=[{"page": page, "where": f"query parameter {name} (script context)"}]))
        elif _breaks_attribute(client, page, name, body, token):
            findings.append(Finding(
                "xss_indicators", "Input breaks out of an HTML attribute", "Security", HIGH, page,
                "A query parameter is placed inside an HTML attribute with its quote characters intact (angle "
                "brackets are encoded, quotes are not), so it can close the attribute and add an event handler. "
                "No script was executed; confirm manually.",
                "Encode quotes in attribute values (HTML-attribute encoding), or never place input in attributes.",
                evidence=f"Sent {name}=<marker>\" data-<marker>=\"1; the page gained the attribute data-<marker>",
                locations=[{"page": page, "where": f"query parameter {name} (attribute value)"}]))
        elif f"<wc{token}>" in body:
            findings.append(Finding(
                "xss_indicators", "Input reflected without HTML encoding", "Security", HIGH, page,
                "A query parameter was reflected into the page with its HTML characters intact, so script "
                "injection (XSS) is likely possible. No script was executed; confirm manually.",
                "Encode all output for its context (HTML, attribute, JavaScript) and validate input.",
                evidence=f"Sent {name}={marker!r}; found <wc{token}> unencoded",
                locations=[{"page": page, "where": f"query parameter {name}"}]))
        if len(findings) >= 6:
            break
    return CheckResult("xss_indicators", "Reflected input (XSS indicators)", "Security",
                       status_from_findings(findings), f"{answered} page(s) probed with a harmless marker"
                       + (f" ({tried - answered} probe(s) got no response)" if tried > answered else ""),
                       findings, tested=answered)


def check_db_errors(client, pages: list[str]) -> CheckResult:
    findings, leaks = [], []
    tried = answered = 0
    seen = set()
    for page in [p for p in pages if urlsplit(p).query][:10]:
        if (urlsplit(page).path, tuple(sorted(k for k, _ in parse_qsl(urlsplit(page).query)))) in seen:
            continue
        seen.add((urlsplit(page).path, tuple(sorted(k for k, _ in parse_qsl(urlsplit(page).query)))))
        p = urlsplit(page)
        params = parse_qsl(p.query, keep_blank_values=True)
        for i, (k, v) in enumerate(params[:3]):
            # an empty value gets a sample first ("1'"): a lone quote can still make valid SQL (LIKE '%'%'), as in
            # Juice Shop's product search, where the empty-valued link was the app's own (QA phase)
            mutated = params[:i] + [(k, (v or "1") + "'")] + params[i + 1:]
            res = client.fetch(urlunsplit((p.scheme, p.netloc, p.path, urlencode(mutated), "")))
            tried += 1
            if res.error or res.status_code is None:
                continue
            answered += 1
            body = (res.body or b"")[:200_000].decode("utf-8", "replace")
            m = DB_ERRORS.search(body)
            t = STACK_TRACE.search(body)
            if t and not m and not any(x.url == page for x in leaks):
                leaks.append(Finding(
                    "information_disclosure", "Error details shown after unexpected input", "Security", MEDIUM, page,
                    f"An unexpected value in the '{k}' parameter produced an error page with a stack trace or debug "
                    "output, which shows internals to anyone.",
                    "Validate input and show a generic error page; log the details on the server.",
                    evidence=t.group(0)[:120], locations=[{"page": page, "where": f"parameter {k}"}]))
            if m:
                findings.append(Finding(
                    "sqli_indicators", "Database error after a quote in a parameter", "Security", HIGH, page,
                    f"Adding a single quote to the '{k}' parameter produced a database error, a common sign "
                    "of SQL injection. Confirm manually; no further payloads were sent.",
                    "Use parameterised queries everywhere and never show database errors to users.",
                    evidence=m.group(0)[:120], locations=[{"page": page, "where": f"parameter {k}"}]))
                break
    out = CheckResult("sqli_indicators", "Database error disclosure (SQL injection indicators)", "Security",
                      status_from_findings(findings),
                      f"{answered} probe(s)" + (f" ({tried - answered} got no response)" if tried > answered else ""),
                      findings, tested=answered)
    out.extra = leaks                                    # reported under information disclosure
    return out


def _text_without(body: bytes, sent: str) -> str:
    """The page's visible text with the value we sent removed (pages often echo it back)."""
    import html as _html
    text = body[:300_000].decode("utf-8", "replace")
    text = SCRIPT_BLOCK.sub(" ", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = _html.unescape(text)
    if sent:
        text = text.replace(sent, " ")
    return " ".join(text.split())


BOOLEAN_PAIRS = {"text": (("' AND '7'='7", "' AND '7'='8"), ("' AND '3'='3", "' AND '3'='4")),
                 "number": ((" AND 7=7", " AND 7=8"), (" AND 3=3", " AND 3=4"))}


def check_boolean_sqli(client, pages: list[str], limit: int = 6) -> CheckResult:
    """Boolean-based SQL injection (QA phase; blind benchmark D07 was missed: no error message is shown).

    For a parameter with a value, the page is fetched twice (it must be stable), then with an always-true and an
    always-false condition appended, twice with different numbers. Injection is indicated when the true condition
    gives exactly the original page and the false one a different page, both times. Only AND is used, which can
    only narrow a query, never OR (which could widen an UPDATE or DELETE); GET requests only."""
    findings, tried, skipped, failed, seen = [], 0, 0, 0, set()
    for page in [p for p in pages if urlsplit(p).query]:
        if len(seen) >= limit or len(findings) >= 3:
            break
        p = urlsplit(page)
        params = parse_qsl(p.query, keep_blank_values=True)
        for i, (k, v) in enumerate(params[:2]):
            if (p.path, k) in seen or not v or len(seen) >= limit:
                continue
            seen.add((p.path, k))

            def get(value, i=i, k=k, params=params, p=p):
                q = params[:i] + [(k, value)] + params[i + 1:]
                res = client.fetch(urlunsplit((p.scheme, p.netloc, p.path, urlencode(q), "")))
                if res.error or res.status_code is None:
                    return None
                return res.status_code, _text_without(res.body or b"", value)
            base, again = get(v), get(v)
            tried += 2
            if base is None or again is None:
                failed += 1                              # no response: not judged
                continue
            if base != again:
                skipped += 1                             # the page changes by itself: not judged
                continue
            kinds = ["number", "text"] if v.isdigit() else ["text"]
            for kind in kinds:
                evidence, ok = [], True
                for true, false in BOOLEAN_PAIRS[kind]:
                    t, f = get(v + true), get(v + false)
                    tried += 2
                    if not (t == base and f is not None and f != base):
                        ok = False
                        break
                    evidence.append(f"{k}={v}{true} → same page; {k}={v}{false} → HTTP {f[0]}, different page")
                if ok:
                    findings.append(Finding(
                        "sqli_boolean", "Page changes with a true or false SQL condition (boolean-based SQL "
                        "injection)", "Security", HIGH, page,
                        f"Appending an always-true condition to the '{k}' parameter left the page unchanged, and an "
                        "always-false one changed it, twice with different values: the value is very likely placed "
                        "in an SQL query. Only harmless AND conditions were sent; confirm manually.",
                        "Use parameterised queries for every value.", evidence="; ".join(evidence)[:400],
                        locations=[{"page": page, "where": f"parameter {k} ({kind} context)"}]))
                    break
    judged = len(seen) - skipped - failed
    summary = f"{judged} of {len(seen)} parameter(s) tested with true/false conditions ({tried} requests)" + \
        (f"; {skipped} skipped because the page changes on every load" if skipped else "") + \
        (f"; {failed} not judged because the page did not answer" if failed else "")
    return CheckResult("sqli_boolean", "Boolean-based SQL injection", "Security", status_from_findings(findings),
                       summary, findings, tested=judged)


LIMIT_WORDS = re.compile(r"too many|rate.?limit|try again (later|in)|temporarily (locked|blocked)|account (is )?locked|"
                         r"captcha|slow down|wait \d+ (seconds|minutes)", re.I)


class _Forms(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.forms.append({"action": a.get("action") or "", "method": (a.get("method") or "get").lower(),
                               "inputs": []})
        elif tag == "input" and self.forms:
            self.forms[-1]["inputs"].append({"name": a.get("name") or "", "type": (a.get("type") or "text").lower(),
                                             "value": a.get("value") or ""})


def check_login_rate_limit(client_factory, login_url: str, attempts: int = 15) -> CheckResult:
    """Sign-in rate limiting (opt-in probe, QA phase; blind benchmark D28 was out of reach).

    Up to ``attempts`` failed sign-ins on the sign-in form, with a user name that cannot exist
    (``wc-ratelimit-<random>@invalid.example``), so no real account is locked; the form is fetched again before
    each attempt for a fresh anti-CSRF token. Limiting is seen as a 429, a Retry-After header, lock-out or CAPTCHA
    wording, or answers that slow down markedly. Nothing else is posted anywhere."""
    import time as _time
    name = "login_rate_limit"
    client = client_factory()
    res = client.fetch(login_url)
    if res.error or not res.is_html:
        return CheckResult(name, "Sign-in rate limiting", "Security", "skipped", "Sign-in page not reachable", [])
    form = next((f for f in _parse_forms(res.body) if any(i["type"] == "password" for i in f["inputs"])), None)
    if form is None or form["method"] != "post":
        return CheckResult(name, "Sign-in rate limiting", "Security", "skipped",
                           "No HTML sign-in form (POST with a password field) on the sign-in page", [])
    action = urljoin(res.final_url or login_url, form["action"] or (res.final_url or login_url))
    if urlsplit(action).netloc != urlsplit(login_url).netloc:
        return CheckResult(name, "Sign-in rate limiting", "Security", "skipped",
                           "The sign-in form posts to another host; not probed", [])
    user = f"wc-ratelimit-{secrets.token_hex(4)}@invalid.example"
    origin = f"{urlsplit(login_url).scheme}://{urlsplit(login_url).netloc}"
    times, statuses, limited = [], [], None
    for n in range(attempts):
        page = client.fetch(login_url) if n else res
        f = next((f for f in _parse_forms(page.body or b"") if any(i["type"] == "password" for i in f["inputs"])),
                 form) if page.error is None else form
        data = []
        user_field = next((i["name"] for i in f["inputs"] if i["type"] in ("email", "text") and i["name"]), None)
        for i in f["inputs"]:
            if not i["name"]:
                continue
            if i["type"] == "password":
                data.append((i["name"], "wc-" + secrets.token_hex(6)))
            elif i["name"] == user_field:
                data.append((i["name"], user))
            elif i["type"] in ("hidden", "text", "email"):
                data.append((i["name"], i["value"]))
        started = _time.perf_counter()
        r = client.api_request(action, "POST", body=urlencode(data).encode(),
                               extra_headers={"Content-Type": "application/x-www-form-urlencoded",
                                              "Origin": origin, "Referer": login_url}, allow_unsafe=True)
        times.append(_time.perf_counter() - started)
        if r.error:
            limited = f"attempt {n + 1}: the connection was refused or failed ({r.error_kind})"
            break
        statuses.append(r.status_code)
        body = (r.body or b"")[:100_000].decode("utf-8", "replace")
        retry = (r.headers or {}).get("Retry-After")
        if n == 0 and r.status_code in (400, 403, 415, 422):
            return CheckResult(name, "Sign-in rate limiting", "Security", "warning",
                               f"The form refused the probe itself (HTTP {r.status_code}); not judged", [])
        if r.status_code == 429 or retry or LIMIT_WORDS.search(body):
            limited = f"attempt {n + 1}: HTTP {r.status_code}" + (f", Retry-After {retry}" if retry else "") + \
                (", limit wording in the page" if LIMIT_WORDS.search(body) else "")
            break
    if limited is None and len(times) >= 6 and min(times[-3:]) > max(1.0, 3 * (sorted(times[:3])[1])):
        limited = "answers slowed down markedly"
    if limited:
        return CheckResult(name, "Sign-in rate limiting", "Security", "passed",
                           f"Failed sign-ins are limited ({limited})", [])
    finding = Finding(name, "No sign-in rate limiting observed", "Security", MEDIUM, login_url,
                      f"{len(statuses)} failed sign-ins in {sum(times):.1f} s were all answered "
                      f"({', '.join(sorted({str(s) for s in statuses}))}) with no 429, Retry-After, lock-out or "
                      "CAPTCHA, and no slow-down, so passwords can be guessed quickly. A limit could start later or "
                      "apply per account; confirm manually.",
                      "Limit failed sign-ins per account and per address (with back-off), and alert on bursts.",
                      evidence=f"{len(statuses)} POSTs to {action[:120]} with a non-existent user name")
    return CheckResult(name, "Sign-in rate limiting", "Security", "failed",
                       f"{len(statuses)} failed sign-in(s) not limited", [finding])


def _parse_forms(body: bytes) -> list[dict]:
    p = _Forms()
    try:
        p.feed(body[:500_000].decode("utf-8", "replace"))
    except Exception:                                         # noqa: BLE001
        pass
    return p.forms


SENSITIVE_PATHS = (
    ("/.env", re.compile(r"^\s*[A-Z][A-Z0-9_]{2,}\s*=", re.M), "Environment file exposed", HIGH),
    ("/.git/HEAD", re.compile(r"^ref: refs/", re.M), "Git repository exposed", HIGH),
    ("/.git/config", re.compile(r"\[core\]"), "Git repository exposed", HIGH),
    ("/backup/", re.compile(r"<title>\s*Index of|Index of /", re.I), "Directory listing", MEDIUM),
    ("/backups/", re.compile(r"<title>\s*Index of|Index of /", re.I), "Directory listing", MEDIUM),
    ("/.DS_Store", re.compile(r"Bud1"), "macOS folder index exposed", LOW),
    ("/server-status", re.compile(r"Apache Server Status", re.I), "Server status page exposed", MEDIUM),
    ("/phpinfo.php", re.compile(r"phpinfo\(\)|PHP Version", re.I), "PHP information page exposed", MEDIUM),
    # QA phase (added after the Juice Shop baseline): Prometheus metrics, a common unauthenticated exposure
    ("/metrics", re.compile(r"^# (HELP|TYPE) [a-zA-Z_:][a-zA-Z0-9_:]* ", re.M), "Metrics endpoint exposed", MEDIUM),
)
# "Index of" (Apache, nginx) and "listing directory" (Node serve-index, added after the Juice Shop baseline)
LISTING = re.compile(r"<title>\s*(Index of|listing directory) /|<h1>\s*Index of /", re.I)
BACKUP = re.compile(r"\.(bak|sql|sql\.gz|dump|old|orig|swp|zip|tar\.gz)$", re.I)


def check_exposed_files(client, url: str) -> CheckResult:
    """A short, fixed list of well-known sensitive paths, and paths the site's robots.txt names: fetched once each
    (GET), reported only if the content looks like the real thing and missing pages answer 404 (no soft 404)."""
    p = urlsplit(url)
    root = urlunsplit((p.scheme, p.netloc, "/", "", ""))
    missing = client.fetch(urlunsplit((p.scheme, p.netloc, f"/webcheck-missing-{secrets.token_hex(4)}", "", "")))
    findings, tried, answered = [], 0, 0
    # a site that answers success for every path (a single-page app's catch-all) is still judged: an answer that
    # is the same as the missing page's is ignored, anything else is looked at (QA phase: Juice Shop's /ftp
    # listing and /metrics were never examined, because the check stopped here)
    soft = missing.error is None and missing.status_code is not None and missing.status_code < 400
    soft_body = (missing.body or b"")[:200_000] if soft else b""
    targets = list(SENSITIVE_PATHS)
    robots = client.fetch(urljoin(root, "/robots.txt"))
    if robots.error is None and robots.status_code == 200:
        for line in (robots.body or b"")[:20_000].decode("utf-8", "replace").splitlines():
            m = re.match(r"\s*Disallow:\s*(/\S*)", line, re.I)
            if m and "*" not in m.group(1) and len(targets) < len(SENSITIVE_PATHS) + 10:
                targets.append((m.group(1), None, "Path named in robots.txt is open", LOW))
    for path, proof, title, sev in targets:
        target = urljoin(root, path)
        res = client.fetch(target)
        tried += 1
        if res.error or res.status_code is None:
            continue
        answered += 1
        if res.status_code != 200:
            continue
        if soft and _same_page((res.body or b"")[:200_000], soft_body):
            continue                                    # the catch-all page, not the file
        body = (res.body or b"")[:200_000].decode("utf-8", "replace")
        if LISTING.search(body):
            title, sev = "Directory listing", MEDIUM
            files = re.findall(r'href="([^"?]+)"', body)
            secret = [f for f in files if BACKUP.search(f)]
            if secret:
                title, sev = "Directory listing exposes backup files", HIGH
        elif proof is not None and not proof.search(body):
            continue
        elif proof is None and not BACKUP.search(path):
            continue                                   # an open robots.txt path is only reported when it lists files
        findings.append(Finding("exposed_files", title, "Security", sev, target,
                                f"{path} is publicly readable and looks like {title.lower()}.",
                                "Remove the file or directory from the web root, or block it in the server.",
                                evidence=body[:120].replace("\n", " ")))
    return CheckResult("exposed_files", "Exposed sensitive files", "Security", status_from_findings(findings),
                       f"{answered} well-known path(s) checked"
                       + (f" ({tried - answered} got no response)" if tried > answered else "") + ("; missing pages answer success, so answers equal to "
                                                               "the missing page were ignored" if soft else ""),
                       findings, tested=answered)


def _same_page(a: bytes, b: bytes) -> bool:
    """Two answers are the same page if equal, or near-equal in length and text (a catch-all with a nonce)."""
    if a == b:
        return True
    if not a or not b or abs(len(a) - len(b)) > 0.05 * max(len(a), len(b)):
        return False
    import difflib
    return difflib.SequenceMatcher(None, a[:20_000], b[:20_000]).quick_ratio() > 0.97


REDIRECT_PARAMS = re.compile(r"^(url|next|redirect|redirect_to|redirect_uri|return|return_to|returnurl|to|dest|"
                             r"destination|goto|target|continue|forward|r|u)$", re.I)
REDIRECT_PROBE = "https://webcheck-redirect-probe.invalid/"


def check_open_redirect(client, pages: list[str]) -> CheckResult:
    """Parameters that look like redirect targets get an outside address; a Location pointing there is reported.
    The redirect is never followed (the probe host does not exist by design)."""
    findings, tried, answered = [], 0, 0
    candidates = [(page, name) for page, name in _probe_targets(pages)
                  if REDIRECT_PARAMS.match(name) or dict(parse_qsl(urlsplit(page).query)).get(name, "").startswith(
                      ("http://", "https://", "/"))]       # chosen first, then capped (round 5: none were reached)
    for page, name in candidates[:10]:
        original = dict(parse_qsl(urlsplit(page).query)).get(name, "")
        # the probe address alone; then, if the link carried an allowed absolute URL, the probe address with that
        # URL inside it: an allow-list that only checks "contains an allowed URL" follows it (QA phase)
        variants = [REDIRECT_PROBE] + ([f"{REDIRECT_PROBE}?u={original}"] if original.startswith(("http://", "https://"))
                                       else [])
        for value in variants:
            res = client.api_request(_with_param(page, name, value), "GET")
            tried += 1
            if res.error is None and res.status_code is not None:
                answered += 1
            loc = (res.headers or {}).get("Location", "") if res.error is None else ""
            if res.status_code in (301, 302, 303, 307, 308) and \
                    urlsplit(loc).hostname == "webcheck-redirect-probe.invalid":
                break
        if res.status_code in (301, 302, 303, 307, 308) and urlsplit(loc).hostname == "webcheck-redirect-probe.invalid":
            findings.append(Finding("open_redirect", "Open redirect", "Security", MEDIUM, page,
                                    f"The '{name}' parameter sends visitors to any address given, which phishing "
                                    "pages can use to borrow this site's name. Confirm manually.",
                                    "Allow only relative paths or a list of known destinations.",
                                    evidence=f"{name}={value[:150]} → {res.status_code} Location: {loc[:120]}",
                                    locations=[{"page": page, "where": f"query parameter {name}"}]))
    return CheckResult("open_redirect", "Open redirect", "Security", status_from_findings(findings),
                       f"{answered} redirect probe(s) answered" + (f" of {tried} sent" if tried > answered else ""),
                       findings, tested=answered)


def check_error_handling(client, url: str) -> CheckResult:
    """A page that does not exist must answer 404 (not 200 or 5xx) without a stack trace or debug output."""
    p = urlsplit(url)
    probe = urlunsplit((p.scheme, p.netloc, f"/webcheck-missing-{secrets.token_hex(4)}", "", ""))
    res = client.fetch(probe)
    findings = []
    if res.error is None and res.status_code is not None:
        body = (res.body or b"")[:200_000].decode("utf-8", "replace")
        if res.status_code >= 500:
            findings.append(Finding("error_handling", "Missing page causes a server error", "Security", MEDIUM,
                                    probe, f"A request for a page that does not exist answered {res.status_code}.",
                                    "Answer 404 with a plain error page.", evidence=f"HTTP {res.status_code}"))
        elif res.status_code < 400:
            findings.append(Finding("error_handling", "Missing pages answer success (soft 404)", "Functional", LOW,
                                    probe, f"A page that does not exist answered {res.status_code}, so broken links "
                                    "and typos look like working pages to users and search engines.",
                                    "Answer 404 for unknown paths.", evidence=f"HTTP {res.status_code}"))
        m = STACK_TRACE.search(body)
        if m:
            findings.append(Finding("error_handling", "Error page shows a stack trace", "Security", MEDIUM, probe,
                                    "The error page for a missing page contains a stack trace or debug output.",
                                    "Disable debug mode and use generic error pages.", evidence=m.group(0)[:120]))
    return CheckResult("error_handling", "Error pages and missing pages", "Security", status_from_findings(findings),
                       f"Unknown path answered {res.status_code}" if res.status_code else "Not checked", findings,
                       tested=1 if res.error is None and res.status_code is not None else 0)


def run_security_checks(client, url: str, first, pages: list[str], probes: bool = True) -> list[CheckResult]:
    checks = [check_cookies(first.final_url or url, first.headers), check_transport(client, url, first),
              check_disclosure(first.final_url or url, first)]
    if probes:
        sqli = check_db_errors(client, pages or [url])
        checks += [check_cors(client, first.final_url or url), check_error_handling(client, first.final_url or url),
                   check_exposed_files(client, first.final_url or url), check_open_redirect(client, pages or [url]),
                   check_reflection(client, pages or [url]), sqli, check_boolean_sqli(client, pages or [url])]
        if getattr(sqli, "extra", None):
            disclosure = next(c for c in checks if c.check_id == "information_disclosure")
            disclosure.findings += sqli.extra
            disclosure.status = status_from_findings(disclosure.findings)
    return checks
