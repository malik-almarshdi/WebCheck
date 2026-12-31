"""Turn an isolated browser run's results into checks and findings (Phases 5 and 7).

The run's data is untrusted (it came out of the sandbox), so everything here is defensive: unexpected types
are skipped, strings are cut to size.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from .findings import HIGH, INFO, LOW, MEDIUM, CheckResult, Finding, status_from_findings

CSRF_NAMES = re.compile(r"csrf|xsrf|token|authenticity|nonce|__requestverification", re.I)
SESSION_NAMES = re.compile(r"sess|sid|auth|token|login|remember|jwt", re.I)


def _s(v, n=300) -> str:
    return str(v)[:n] if v is not None else ""


def _pages(data: dict) -> list[dict]:
    return [p for p in (data.get("pages") or []) if isinstance(p, dict)][:100]


def _host(u: str) -> str:
    return (urlsplit(u).hostname or "").lower()


_SCOPE_ERRORS = ("ERR_TUNNEL_CONNECTION_FAILED", "ERR_PROXY_CONNECTION_FAILED", "ERR_NAME_NOT_RESOLVED",
                 "ERR_CONNECTION_REFUSED", "ERR_BLOCKED_BY_CLIENT")


def _out_of_scope_error(p: dict) -> bool:
    """A navigation that ended on another host the egress policy refused (not the site's own failure)."""
    err = _s(p.get("error"), 300)
    final = _s(p.get("final_url"), 500) or _s(p.get("url"), 500)
    return any(e in err for e in _SCOPE_ERRORS) and (
        _host(final) != _host(_s(p.get("url"), 500)) or "://" in urlsplit(_s(p.get("url"), 500)).query)


def navigation(data: dict) -> CheckResult:
    f = []
    for p in _pages(data):
        url = _s(p.get("url"), 500)
        if p.get("egress_refused"):
            f.append(Finding("browser_navigation", "Page outside the authorised scope", "Functional", INFO, url,
                             "The browser was not allowed to load this page (outside the website's scope).",
                             "Nothing to fix on the site; only authorised hosts are tested.", evidence="egress refused"))
        elif p.get("error") and _out_of_scope_error(p):
            f.append(Finding("browser_navigation", "Page left the authorised scope", "Functional", INFO, url,
                             "Loading this page led outside the website being tested (for example a redirect to "
                             "another site), so the browser was not allowed to follow it.",
                             "Nothing to fix if the redirect is intended; see the open-redirect check otherwise.",
                             evidence=_s(p.get("error"), 200)))
        elif isinstance(p.get("status"), int) and p["status"] in (401, 403):
            f.append(Finding("browser_navigation", f"Linked page refused to this account (HTTP {p['status']})",
                             "Functional", LOW, url,
                             f"A page linked from the site answered {p['status']} to the signed-in test account.",
                             "Hide links to pages the user may not open, or check the role is right.",
                             evidence=f"HTTP {p['status']}"))
        elif p.get("error"):
            f.append(Finding("browser_navigation", "Page failed to load in a browser", "Functional", HIGH, url,
                             f"A real browser could not load the page: {_s(p.get('error'), 200)}",
                             "Check the page loads in a browser (timeouts, crashes, blocked resources).",
                             evidence=_s(p.get("error"), 200)))
        elif isinstance(p.get("status"), int) and p["status"] >= 400:
            f.append(Finding("browser_navigation", f"Page returned HTTP {p['status']} in a browser", "Functional",
                             HIGH if p["status"] >= 500 else MEDIUM, url,
                             f"Loading the page in a browser returned {p['status']}.",
                             "Fix the page or remove links to it.", evidence=f"HTTP {p['status']}"))
    n = len(_pages(data))
    return CheckResult("browser_navigation", "Navigation and page load", "Functional", status_from_findings(f),
                       f"{n} page(s) loaded in an isolated browser", f, tested=n)


def console(data: dict) -> CheckResult:
    f = []
    n_pages = sum(1 for p in _pages(data) if not p.get("error"))
    for p in _pages(data):
        url = _s(p.get("url"), 500)
        errs = [e for e in (p.get("page_errors") or []) if isinstance(e, str)]
        # "Failed to load resource" repeats what the navigation and network checks already report
        cons = [c for c in (p.get("console") or []) if isinstance(c, dict) and c.get("type") == "error"
                and "Failed to load resource" not in _s(c.get("text"))]
        if errs:
            f.append(Finding("browser_console", "Uncaught JavaScript error", "Functional", MEDIUM, url,
                             f"{len(errs)} uncaught script error(s) on the page; first: {_s(errs[0], 200)}",
                             "Fix the script error; broken scripts often break features silently.",
                             evidence="\n".join(_s(e, 200) for e in errs[:5])))
        if cons:
            f.append(Finding("browser_console", "Console errors", "Functional", LOW, url,
                             f"{len(cons)} console error(s); first: {_s(cons[0].get('text'), 200)}",
                             "Review and fix console errors.",
                             evidence="\n".join(_s(c.get("text"), 200) for c in cons[:5])))
    return CheckResult("browser_console", "Browser console errors", "Functional", status_from_findings(f),
                       "Console and uncaught errors", f, tested=n_pages)


def network(data: dict) -> CheckResult:
    f, outside = [], 0
    n_pages = sum(1 for p in _pages(data) if not p.get("error"))
    for p in _pages(data):
        url = _s(p.get("url"), 500)
        failed = [r for r in (p.get("failed_requests") or []) if isinstance(r, dict)
                  and "ERR_ABORTED" not in _s(r.get("error"))]
        mine = [r for r in failed if _host(_s(r.get("url"), 500)) == _host(url)]
        outside += len(failed) - len(mine)          # other hosts: refused by the test's egress policy, not broken
        failed = mine
        bad = [r for r in (p.get("http_errors") or []) if isinstance(r, dict) and _s(r.get("url"), 500) != url]
        if failed:
            f.append(Finding("browser_network", "Page resources failed to load", "Functional", MEDIUM, url,
                             f"{len(failed)} resource(s) failed; first: {_s(failed[0].get('url'), 200)}",
                             "Fix or remove the failing resources.",
                             evidence="\n".join(f"{_s(r.get('url'), 200)} ({_s(r.get('error'), 80)})" for r in failed[:5])))
        if bad:
            f.append(Finding("browser_network", "Page resources returned errors", "Functional", MEDIUM, url,
                             f"{len(bad)} resource(s) returned HTTP errors; first: {_s(bad[0].get('url'), 200)} "
                             f"({bad[0].get('status')})", "Fix or remove the broken resources.",
                             evidence="\n".join(f"{_s(r.get('url'), 200)} → {r.get('status')}" for r in bad[:5])))
    return CheckResult("browser_network", "Failed and broken page resources", "Functional",
                       status_from_findings(f), "Requests made by the pages"
                       + (f"; {outside} request(s) to other hosts not loaded (outside the test scope)" if outside else ""),
                       f, tested=n_pages)


def forms(data: dict) -> tuple[CheckResult, CheckResult]:
    f, csrf, seen, count, n_post = [], [], set(), 0, 0
    login = data.get("login") if isinstance(data.get("login"), dict) else {}
    extra = [{"url": login.get("page_url"), "final_url": login.get("page_url"), "inventory": login["inventory"]}] \
        if isinstance(login.get("inventory"), dict) and login.get("page_url") else []
    for p in [*extra, *_pages(data)]:
        url = _s(p.get("final_url") or p.get("url"), 500)
        inv = p.get("inventory") if isinstance(p.get("inventory"), dict) else {}
        for form in (inv.get("forms") or [])[:50]:
            if not isinstance(form, dict):
                continue
            action, method = _s(form.get("action"), 500), _s(form.get("method"), 10).lower()
            key = (action, method, tuple(sorted(_s(i.get("name"), 80) for i in form.get("inputs") or []
                                                if isinstance(i, dict))))
            if key in seen:
                continue
            seen.add(key)
            count += 1
            inputs = [i for i in (form.get("inputs") or []) if isinstance(i, dict)]
            has_password = any(i.get("type") == "password" for i in inputs)
            where = [{"page": url, "where": f"<form method={method} action={action[:150]}>"}]
            if url.startswith("https://") and action.startswith("http://"):
                f.append(Finding("forms", "Form submits over plain HTTP", "Functional", HIGH, url,
                                 "A form on an HTTPS page sends its data to an http:// address.",
                                 "Submit forms to HTTPS addresses only.", evidence=action, locations=where))
            if has_password and url.startswith("http://"):
                f.append(Finding("forms", "Password field on a page without HTTPS", "Security", HIGH, url,
                                 "A password is typed into a page that is not served over HTTPS.",
                                 "Serve sign-in pages over HTTPS only.", locations=where))
            if action and _host(action) and _host(url) and _host(action) != _host(url):
                f.append(Finding("forms", "Form submits to another host", "Functional", LOW, url,
                                 f"The form posts to {_host(action)}.", "Confirm the destination is intended.",
                                 evidence=action, locations=where))
            # <output> and <object> are form elements but not fields anyone fills in (Juice Shop's upload
            # progress <output> was reported: QA phase)
            unlabeled = [i for i in inputs if i.get("type") not in ("hidden", "submit", "button", "reset", "image",
                                                                    "fieldset", "output", "object")
                         and not i.get("hasLabel")]
            if unlabeled:
                f.append(Finding("forms", "Form fields without labels", "Accessibility", LOW, url,
                                 f"{len(unlabeled)} field(s) have no label or aria-label: "
                                 + ", ".join(_s(i.get("name") or i.get("type"), 40) for i in unlabeled[:5]),
                                 "Give every field a <label> (or aria-label).", locations=where))
            if method == "post":
                n_post += 1
                hidden = [h for h in (form.get("hidden_names") or []) if isinstance(h, str)]
                if not any(CSRF_NAMES.search(h) for h in hidden):
                    csrf.append(Finding("csrf_indicators", "POST form without a visible anti-CSRF token", "Security",
                                        MEDIUM, url, "The form has no hidden field that looks like an anti-CSRF token. "
                                        "The site may still protect it (SameSite cookies, headers); confirm manually.",
                                        "Protect state-changing forms with a per-session token or equivalent.",
                                        evidence=f"hidden fields: {', '.join(hidden[:10]) or 'none'}",
                                        locations=where))
    return (CheckResult("forms", "Forms and validation", "Functional", status_from_findings(f),
                        f"{count} distinct form(s) inspected", f, tested=count),
            CheckResult("csrf_indicators", "CSRF protection indicators", "Security", status_from_findings(csrf),
                        "POST forms checked for anti-CSRF tokens (needs confirmation)", csrf, tested=n_post))


def authentication(data: dict, target: str, kind: str | None) -> list[CheckResult]:
    login = data.get("login") if isinstance(data.get("login"), dict) else None
    if login is None:
        return []
    f = []
    if not login.get("ok"):
        f.append(Finding("authentication", "Sign-in with the configured credential failed", "Security", HIGH, target,
                         f"The {kind or 'credential'} sign-in did not succeed: {_s(login.get('error'), 200) or 'still on a sign-in page'}",
                         "Check the credential and the sign-in selectors on the website's test profile.",
                         evidence=_s(login.get("final_url"), 300)))
    checks = [CheckResult("authentication", "Sign-in with the configured credential", "Security",
                          status_from_findings(f), "Signed in" if login.get("ok") else "Sign-in failed", f)]
    s, cookies = [], []
    site = _host(target)
    for c in data.get("cookies") or []:
        if not isinstance(c, dict):
            continue
        dom = _s(c.get("domain"), 200).lstrip(".").lower()
        if not (dom == site or site.endswith("." + dom)):
            continue
        name = _s(c.get("name"), 80)
        if not SESSION_NAMES.search(name):
            continue
        cookies.append(name)
        if target.startswith("https://") and not c.get("secure"):
            s.append(Finding("session_security", "Session cookie without Secure", "Security", MEDIUM, target,
                             f"The session cookie '{name}' can be sent over plain HTTP.", "Set Secure.",
                             evidence=f"{name}: secure=false"))
        if not c.get("httpOnly"):
            s.append(Finding("session_security", "Session cookie readable by scripts", "Security", MEDIUM, target,
                             f"The session cookie '{name}' is not HttpOnly, so an XSS flaw could steal it.",
                             "Set HttpOnly.", evidence=f"{name}: httpOnly=false"))
        if _s(c.get("sameSite")).lower() == "none":
            s.append(Finding("session_security", "Session cookie sent cross-site", "Security", LOW, target,
                             f"The session cookie '{name}' has SameSite=None.", "Use SameSite=Lax or Strict.",
                             evidence=f"{name}: SameSite=None"))
    checks.append(CheckResult("session_security", "Session cookie security", "Security", status_from_findings(s),
                              "Cookies after sign-in (names and flags only)", s, tested=len(cookies)))
    return checks


SOFT_DENIAL = re.compile(r"(\b40[13]\b.{0,80}(not allowed|forbidden|denied|unauthori[sz]ed|permission|sign in)|"
                         r"access denied|not (allowed|authori[sz]ed|permitted) to (access|view|see) this)", re.I | re.S)


def _route(url: str) -> str:
    """Path plus a hash route ("/#/administration"): a single-page app's guard redirects by changing the route."""
    p = urlsplit(url)
    frag = p.fragment[1:] if p.fragment.startswith("!") else p.fragment
    return p.path.rstrip("/") + ("#" + urlsplit(frag).path.rstrip("/") if frag.startswith("/") else "")


def access_control(data: dict, target: str, login_url: str | None) -> list[CheckResult]:
    rows = [r for r in (data.get("restricted") or []) if isinstance(r, dict)]
    if not rows:
        return []
    f, inconclusive, by_message = [], [], []
    for r in rows:
        path = _s(r.get("path"), 300)
        status, final = r.get("status"), _s(r.get("final_url"), 500)
        if r.get("error") or not isinstance(status, int):
            inconclusive.append(path)                      # review SR-04: never silently counted as denied
            continue
        # denied = an error status, or sent somewhere else (typically the sign-in page). A password field on the
        # page itself is not a denial: a settings page can contain one (review SR-04)
        redirected_away = _route(final) != _route(target.rstrip("/") + path)
        # a single-page app answers 200 for every route and shows its own refusal ("403 You are not allowed to
        # access this page!", Juice Shop): counted as denied only with an explicit refusal, never on silence
        refused_in_page = status == 200 and bool(SOFT_DENIAL.search(_s(r.get("text"), 2000)))
        denied = status in (401, 403, 404) or redirected_away or refused_in_page
        if refused_in_page and not (status in (401, 403, 404) or redirected_away):
            by_message.append(path)
        if not denied and 400 <= status:
            inconclusive.append(path)
        elif not denied:
            f.append(Finding("access_control", "Restricted page reachable with this role", "Security", HIGH,
                             target.rstrip("/") + path,
                             f"{path} is listed as off-limits for this credential but answered {status} with content.",
                             "Enforce the role check on the server for this page.",
                             evidence=f"HTTP {status}; text starts: {_s(r.get('text'), 120)!r}"))
    if by_message:       # independent review QA-06: a refusal shown in the page is weaker evidence than a 403
        f.append(Finding("access_control", "Restricted pages refused only by a message in the page", "Security", INFO,
                         target, f"{len(by_message)} restricted path(s) answered 200 and showed a refusal message "
                         "(typical of single-page apps). Counted as denied; confirm that the data behind them is "
                         "also refused by the server: " + ", ".join(by_message[:5]),
                         "Check that the app's API refuses these data to this role, not only its pages.",
                         evidence=", ".join(by_message[:10])))
    if inconclusive:
        f.append(Finding("access_control", "Restricted pages could not be checked", "Security", INFO, target,
                         f"{len(inconclusive)} restricted path(s) gave an error or an unexpected answer, so access "
                         "could not be decided: " + ", ".join(inconclusive[:5]),
                         "Check these paths manually.", evidence=", ".join(inconclusive[:10])))
    status = status_from_findings(f)
    if inconclusive and status == "passed":
        status = "warning"
    return [CheckResult("access_control", "Role-specific access", "Security", status,
                        f"{len(rows) - len(inconclusive)} of {len(rows)} restricted path(s) decided with this credential",
                        f, tested=len(rows) - len(inconclusive))]


def responsive(data: dict) -> CheckResult | None:
    pages = [p for p in _pages(data) if isinstance(p.get("mobile_overflow"), (int, float))]
    if not pages:
        return None
    f = [Finding("responsive_layout", "Page wider than a phone screen", "Functional", LOW, _s(p.get("url"), 500),
                 f"At a 390-pixel-wide viewport the page is {int(p['mobile_overflow'])} px wider than the screen, so "
                 "people on phones must scroll sideways.",
                 "Let wide elements (tables, code, images) wrap or scroll inside their own container.",
                 evidence=f"overflow {int(p['mobile_overflow'])} px at 390 px")
         for p in pages if p["mobile_overflow"] > 2]
    return CheckResult("responsive_layout", "Responsive layout (phone width)", "Functional", status_from_findings(f),
                       f"{len(pages)} page(s) checked at 390 px", f, tested=len(pages))


def input_probes(data: dict) -> list[CheckResult]:
    """Markers sent into signed-in pages' GET parameters by the browser (the HTTP probes cover public pages)."""
    rows = [r for r in (data.get("input_probes") or []) if isinstance(r, dict)]
    if not rows:
        return []
    xss = [Finding("xss_signed_in", "Input reflected without HTML encoding (signed-in page)", "Security", HIGH,
                   _s(r.get("url"), 500), f"The parameter '{_s(r.get('param'), 60)}' was reflected into a signed-in "
                   "page as markup (a harmless marker element appeared in the page). Script injection is likely; "
                   "confirm manually.", "Encode output for its context and validate input.",
                   evidence=f"parameter {_s(r.get('param'), 60)}", locations=[{"page": _s(r.get("url"), 500),
                                                                             "where": f"query parameter {_s(r.get('param'), 60)}"}])
           for r in rows if r.get("kind") == "reflection" and r.get("hit")]
    xss += [Finding("xss_signed_in", "Input breaks out of an HTML attribute (signed-in page)", "Security", HIGH,
                    _s(r.get("url"), 500), f"A quote in the parameter '{_s(r.get('param'), 60)}' closed an HTML "
                    "attribute and the marker became an attribute of its own: an event-handler attribute could run "
                    "script. Confirm manually.", "Encode quotes in attribute values (and every output for its context).",
                    evidence=f"parameter {_s(r.get('param'), 60)}: new attribute data-<marker> in the page",
                    locations=[{"page": _s(r.get("url"), 500), "where": f"query parameter {_s(r.get('param'), 60)}"}])
            for r in rows if r.get("kind") == "attribute" and r.get("hit")
            and not any(x.url == _s(r.get("url"), 500) for x in xss)]
    sql = [Finding("sqli_signed_in", "Database error after a quote (signed-in page)", "Security", HIGH,
                   _s(r.get("url"), 500), f"Adding a quote to '{_s(r.get('param'), 60)}' produced a database error on "
                   "a signed-in page, a common sign of SQL injection. Confirm manually.",
                   "Use parameterised queries and never show database errors.", evidence=_s(r.get("evidence"), 120))
           for r in rows if r.get("kind") == "sql" and r.get("hit")]
    n_x = sum(1 for r in rows if r.get("kind") == "reflection" and not r.get("error"))
    n_s = sum(1 for r in rows if r.get("kind") == "sql" and not r.get("error"))
    return [CheckResult("xss_signed_in", "Reflected input on signed-in pages", "Security", status_from_findings(xss),
                        f"{n_x} parameter(s) probed in the browser", xss, tested=n_x),
            CheckResult("sqli_signed_in", "Database errors on signed-in pages", "Security", status_from_findings(sql),
                        f"{n_s} parameter(s) probed in the browser", sql, tested=n_s)]


def script_signals(data: dict) -> list[CheckResult]:
    """Script running from content, seen in the browser (QA phase): a search field whose text became markup, and
    JavaScript dialogs that pages opened while only being loaded."""
    searches = [r for r in (data.get("search_probes") or []) if isinstance(r, dict)]
    pages = [p for p in (data.get("pages") or []) if isinstance(p, dict)]
    if not searches and not pages:
        return []
    found = [Finding("dom_xss", "Search text rendered as markup (DOM-based or reflected XSS)", "Security", HIGH,
                     _s(r.get("after") or r.get("url"), 500),
                     f"Text typed into the search field{' ' + repr(_s(r.get('field'), 60)) if r.get('field') else ''} "
                     "came back as an HTML element in the page (a harmless marker element appeared). Script in the "
                     "same place would run. Confirm manually.",
                     "Insert user text with textContent or the framework's escaping, never as HTML; review any "
                     "bypass of the framework's sanitiser.",
                     evidence=f"after Enter: {_s(r.get('after'), 200)}",
                     locations=[{"page": _s(r.get("url"), 500), "where": "search field"}])
             for r in searches if r.get("hit")]
    for p in pages:
        for d in (p.get("dialogs") or [])[:1]:
            found.append(Finding(
                "dom_xss", "Page opened a JavaScript dialog by itself", "Security", MEDIUM, _s(p.get("url"), 500),
                f"Only loading this page opened a JavaScript {_s(d.get('type'), 20)} dialog. Pages rarely do this; it "
                "is the usual proof of injected script (stored or DOM-based XSS). Needs human verification.",
                "Find what opened the dialog; if it comes from stored content, encode that content on output.",
                evidence=f"{_s(d.get('type'), 20)}: {_s(d.get('message'), 100)!r}"))
    n = sum(1 for r in searches if not r.get("error"))
    return [CheckResult("dom_xss", "Script injection seen in the browser", "Security", status_from_findings(found),
                        f"{n} search field(s) probed; dialogs watched on {len(pages)} page(s)", found, tested=n + len(pages))]


def object_access(data: dict, standard_account: bool = False) -> list[CheckResult]:
    """Object-level authorisation (IDOR) for the app's own numeric-id GET calls (QA phase).

    High only when both objects name an owner and the owners differ, and the neighbour is refused without
    credentials (so it is not public); otherwise a candidate for human verification."""
    rows = [r for r in (data.get("object_probes") or []) if isinstance(r, dict) and r.get("url")]
    if not rows:
        return []
    found = []
    for r in rows:
        for n in r.get("neighbours") or []:
            if n.get("status") != 200 or not n.get("json") or n.get("empty"):
                continue
            anon = n.get("anonymous_status")
            if isinstance(anon, int) and anon < 400:
                continue                                   # public data: readable without signing in at all
            own, theirs = r.get("own_owner"), n.get("owner")
            if own and theirs and own == theirs:
                continue                                   # another object of this same user
            if own and theirs and own != theirs:
                found.append(Finding(
                    "idor", "Signed-in user can read another user's object (IDOR)", "Security",
                    HIGH if standard_account else MEDIUM,
                    _s(n.get("url"), 500),
                    f"With this session's own credentials, {_s(n.get('url'), 200)} answered 200 with an object owned "
                    f"by {_s(theirs, 60)}, while the session's own object ({_s(r.get('url'), 200)}) is owned by "
                    f"{_s(own, 60)}. Without credentials it answered {anon}.",
                    "Check on the server that the signed-in user owns (or may read) every object requested by id."
                    + ("" if standard_account else " If this credential is an administrator's, this can be "
                       "intended: mark the profile's account as standard to rate such findings High."),
                    evidence=f"own {_s(own, 60)}; neighbour {_s(theirs, 60)}; anonymous HTTP {anon}"))
            else:
                found.append(Finding(
                    "idor", "Neighbouring object readable (possible IDOR)", "Security", MEDIUM, _s(n.get("url"), 500),
                    f"The app requested {_s(r.get('url'), 200)} for this session; the neighbouring id "
                    f"{_s(n.get('url'), 200)} also answered 200 with data to this session and {anon} without "
                    "credentials. Whether it belongs to someone else could not be told from the answer: verify "
                    "manually.", "Check object ownership on the server for every request by id.",
                    evidence=f"neighbour HTTP 200 (JSON); anonymous HTTP {anon}"))
            break                                          # one finding per kind of URL
    probed = sum(len(r.get("neighbours") or []) for r in rows)
    return [CheckResult("idor", "Object-level authorisation (IDOR)", "Security", status_from_findings(found),
                        f"{len(rows)} kind(s) of object URL, {probed} neighbouring id(s) tried", found, tested=probed)]
