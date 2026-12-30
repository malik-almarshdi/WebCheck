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
import ssl
from datetime import datetime, timezone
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
                       f"{len(_cookie_list(headers))} cookie(s) checked", findings)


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
                       "Probed with a foreign Origin", findings)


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
                       f"Certificate valid for {days} more day(s)" if days is not None else "Certificate not checked",
                       findings)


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


def check_reflection(client, pages: list[str]) -> CheckResult:
    findings = []
    token = "wc" + secrets.token_hex(4)
    marker = f'{token}\'"><wc{token}>'
    tried = 0
    for page, name in _probe_targets(pages)[:30]:
        res = client.fetch(_with_param(page, name, marker))
        tried += 1
        if res.error or not res.is_html:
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
                       status_from_findings(findings), f"{tried} page(s) probed with a harmless marker", findings)


def check_db_errors(client, pages: list[str]) -> CheckResult:
    findings, leaks = [], []
    tried = 0
    seen = set()
    for page in [p for p in pages if urlsplit(p).query][:10]:
        if (urlsplit(page).path, tuple(sorted(k for k, _ in parse_qsl(urlsplit(page).query)))) in seen:
            continue
        seen.add((urlsplit(page).path, tuple(sorted(k for k, _ in parse_qsl(urlsplit(page).query)))))
        p = urlsplit(page)
        params = parse_qsl(p.query, keep_blank_values=True)
        for i, (k, v) in enumerate(params[:3]):
            mutated = params[:i] + [(k, v + "'")] + params[i + 1:]
            res = client.fetch(urlunsplit((p.scheme, p.netloc, p.path, urlencode(mutated), "")))
            tried += 1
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
                      status_from_findings(findings), f"{tried} probe(s)", findings)
    out.extra = leaks                                    # reported under information disclosure
    return out


SENSITIVE_PATHS = (
    ("/.env", re.compile(r"^\s*[A-Z][A-Z0-9_]{2,}\s*=", re.M), "Environment file exposed", HIGH),
    ("/.git/HEAD", re.compile(r"^ref: refs/", re.M), "Git repository exposed", HIGH),
    ("/.git/config", re.compile(r"\[core\]"), "Git repository exposed", HIGH),
    ("/backup/", re.compile(r"<title>\s*Index of|Index of /", re.I), "Directory listing", MEDIUM),
    ("/backups/", re.compile(r"<title>\s*Index of|Index of /", re.I), "Directory listing", MEDIUM),
    ("/.DS_Store", re.compile(r"Bud1"), "macOS folder index exposed", LOW),
    ("/server-status", re.compile(r"Apache Server Status", re.I), "Server status page exposed", MEDIUM),
    ("/phpinfo.php", re.compile(r"phpinfo\(\)|PHP Version", re.I), "PHP information page exposed", MEDIUM),
)
LISTING = re.compile(r"<title>\s*Index of|<h1>\s*Index of /", re.I)
BACKUP = re.compile(r"\.(bak|sql|sql\.gz|dump|old|orig|swp|zip|tar\.gz)$", re.I)


def check_exposed_files(client, url: str) -> CheckResult:
    """A short, fixed list of well-known sensitive paths, and paths the site's robots.txt names: fetched once each
    (GET), reported only if the content looks like the real thing and missing pages answer 404 (no soft 404)."""
    p = urlsplit(url)
    root = urlunsplit((p.scheme, p.netloc, "/", "", ""))
    missing = client.fetch(urlunsplit((p.scheme, p.netloc, f"/webcheck-missing-{secrets.token_hex(4)}", "", "")))
    findings, tried = [], 0
    if missing.error is None and missing.status_code is not None and missing.status_code < 400:
        return CheckResult("exposed_files", "Exposed sensitive files", "Security", "skipped",
                           "Missing pages answer success here, so file probes cannot be judged", [])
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
        if res.error or res.status_code != 200:
            continue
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
                       f"{tried} well-known path(s) checked", findings)


REDIRECT_PARAMS = re.compile(r"^(url|next|redirect|redirect_to|redirect_uri|return|return_to|returnurl|to|dest|"
                             r"destination|goto|target|continue|forward|r|u)$", re.I)
REDIRECT_PROBE = "https://webcheck-redirect-probe.invalid/"


def check_open_redirect(client, pages: list[str]) -> CheckResult:
    """Parameters that look like redirect targets get an outside address; a Location pointing there is reported.
    The redirect is never followed (the probe host does not exist by design)."""
    findings, tried = [], 0
    candidates = [(page, name) for page, name in _probe_targets(pages)
                  if REDIRECT_PARAMS.match(name) or dict(parse_qsl(urlsplit(page).query)).get(name, "").startswith(
                      ("http://", "https://", "/"))]       # chosen first, then capped (round 5: none were reached)
    for page, name in candidates[:10]:
        res = client.api_request(_with_param(page, name, REDIRECT_PROBE), "GET")
        tried += 1
        loc = (res.headers or {}).get("Location", "") if res.error is None else ""
        if res.status_code in (301, 302, 303, 307, 308) and urlsplit(loc).hostname == "webcheck-redirect-probe.invalid":
            findings.append(Finding("open_redirect", "Open redirect", "Security", MEDIUM, page,
                                    f"The '{name}' parameter sends visitors to any address given, which phishing "
                                    "pages can use to borrow this site's name. Confirm manually.",
                                    "Allow only relative paths or a list of known destinations.",
                                    evidence=f"{name}={REDIRECT_PROBE} → {res.status_code} Location: {loc[:120]}",
                                    locations=[{"page": page, "where": f"query parameter {name}"}]))
    return CheckResult("open_redirect", "Open redirect", "Security", status_from_findings(findings),
                       f"{tried} redirect-like parameter(s) probed", findings)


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
                       f"Unknown path answered {res.status_code}" if res.status_code else "Not checked", findings)


def run_security_checks(client, url: str, first, pages: list[str], probes: bool = True) -> list[CheckResult]:
    checks = [check_cookies(first.final_url or url, first.headers), check_transport(client, url, first),
              check_disclosure(first.final_url or url, first)]
    if probes:
        sqli = check_db_errors(client, pages or [url])
        checks += [check_cors(client, first.final_url or url), check_error_handling(client, first.final_url or url),
                   check_exposed_files(client, first.final_url or url), check_open_redirect(client, pages or [url]),
                   check_reflection(client, pages or [url]), sqli]
        if getattr(sqli, "extra", None):
            disclosure = next(c for c in checks if c.check_id == "information_disclosure")
            disclosure.findings += sqli.extra
            disclosure.status = status_from_findings(disclosure.findings)
    return checks
