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
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .findings import HIGH, LOW, MEDIUM, CheckResult, Finding, status_from_findings

CORS_PROBE_ORIGIN = "https://webcheck-cors-probe.invalid"
STACK_TRACE = re.compile(r"(Traceback \(most recent call last\)|at [\w.$]+\([\w.]+\.java:\d+\)|"
                         r"Exception in thread|System\.[A-Za-z.]+Exception|Fatal error: .* on line \d+|"
                         r"Werkzeug Debugger|<title>.*Exception.*</title>|DEBUG = True)", re.I | re.S)
DB_ERRORS = re.compile(r"(SQL syntax.*MySQL|Warning.*mysql_|PostgreSQL.*ERROR|ERROR:\s+syntax error at or near|"
                       r"unterminated quoted string|SQLite3?::|sqlite3\.OperationalError|ORA-\d{5}|"
                       r"Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark|SQLSTATE\[)", re.I)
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
        ctx = ssl.create_default_context()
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


def check_reflection(client, pages: list[str]) -> CheckResult:
    findings = []
    token = "wc" + secrets.token_hex(4)
    marker = f'{token}"><wc{token}>'
    tried = 0
    for page, name in _probe_targets(pages)[:8]:
        res = client.fetch(_with_param(page, name, marker))
        tried += 1
        if res.error or not res.is_html:
            continue
        body = res.body.decode("utf-8", "replace")
        if f"<wc{token}>" in body:
            findings.append(Finding(
                "xss_indicators", "Input reflected without HTML encoding", "Security", HIGH, page,
                "A query parameter was reflected into the page with its HTML characters intact, so script "
                "injection (XSS) is likely possible. No script was executed; confirm manually.",
                "Encode all output for its context (HTML, attribute, JavaScript) and validate input.",
                evidence=f"Sent {name}={marker!r}; found <wc{token}> unencoded",
                locations=[{"page": page, "where": f"query parameter {name}"}]))
        if len(findings) >= 3:
            break
    return CheckResult("xss_indicators", "Reflected input (XSS indicators)", "Security",
                       status_from_findings(findings), f"{tried} page(s) probed with a harmless marker", findings)


def check_db_errors(client, pages: list[str]) -> CheckResult:
    findings = []
    tried = 0
    for page in [p for p in pages if urlsplit(p).query][:5]:
        p = urlsplit(page)
        params = parse_qsl(p.query, keep_blank_values=True)
        for i, (k, v) in enumerate(params[:3]):
            mutated = params[:i] + [(k, v + "'")] + params[i + 1:]
            res = client.fetch(urlunsplit((p.scheme, p.netloc, p.path, urlencode(mutated), "")))
            tried += 1
            body = (res.body or b"")[:200_000].decode("utf-8", "replace")
            m = DB_ERRORS.search(body)
            if m:
                findings.append(Finding(
                    "sqli_indicators", "Database error after a quote in a parameter", "Security", HIGH, page,
                    f"Adding a single quote to the '{k}' parameter produced a database error, a common sign "
                    "of SQL injection. Confirm manually; no further payloads were sent.",
                    "Use parameterised queries everywhere and never show database errors to users.",
                    evidence=m.group(0)[:120], locations=[{"page": page, "where": f"parameter {k}"}]))
                break
    return CheckResult("sqli_indicators", "Database error disclosure (SQL injection indicators)", "Security",
                       status_from_findings(findings), f"{tried} probe(s)", findings)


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
        checks += [check_cors(client, first.final_url or url), check_error_handling(client, first.final_url or url),
                   check_reflection(client, pages or [url]),
                   check_db_errors(client, pages or [url])]
    return checks
