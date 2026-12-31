"""Front-end dependency, licence and third-party asset audit (Phase 8).

Inputs come from what the scan actually saw: the browser's inventory (script and stylesheet tags, library
globals, every loaded resource) or, without the browser, the start page's HTML. Nothing is downloaded or run.

The advisory list below is a small, curated, offline table of well-known issues in popular front-end
libraries (each with its public CVE). It is not a complete vulnerability database: a clean result means
"none of the listed issues", and the report says so.
"""
from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from .findings import HIGH, INFO, LOW, MEDIUM, CheckResult, Finding, status_from_findings

# library: [(fixed_in, severity, advisory)] — the issue applies to versions below fixed_in
ADVISORIES = {
    "jquery": [("1.9.0", MEDIUM, "CVE-2012-6708: XSS via selector strings"),
               ("3.0.0", MEDIUM, "CVE-2015-9251: cross-domain AJAX responses executed as script"),
               ("3.4.0", MEDIUM, "CVE-2019-11358: prototype pollution in jQuery.extend"),
               ("3.5.0", MEDIUM, "CVE-2020-11022 / CVE-2020-11023: XSS in HTML manipulation methods")],
    "jquery-ui": [("1.13.0", MEDIUM, "CVE-2021-41182/41183/41184: XSS in widget options")],
    "bootstrap": [("3.4.1", MEDIUM, "CVE-2019-8331: XSS in tooltip/popover data-template"),
                  ("4.3.1", MEDIUM, "CVE-2019-8331: XSS in tooltip/popover data-template (4.x)")],
    "lodash": [("4.17.21", HIGH, "CVE-2021-23337: command injection in template"),
               ("4.17.12", HIGH, "CVE-2019-10744: prototype pollution in defaultsDeep")],
    "moment": [("2.29.4", HIGH, "CVE-2022-31129: ReDoS in RFC 2822 parsing"),
               ("2.29.2", HIGH, "CVE-2022-24785: path traversal in locale loading")],
    "handlebars": [("4.7.7", HIGH, "CVE-2021-23369 / CVE-2021-23383: remote code execution in templates")],
    "angularjs": [("999", MEDIUM, "AngularJS (1.x) reached end of life in January 2022 and receives no fixes")],
    "vue": [("2.999", LOW, "Vue 2 reached end of life on 31 December 2023")],
}
LICENCES = {"jquery": "MIT", "jquery-ui": "MIT", "bootstrap": "MIT", "lodash": "MIT", "moment": "MIT",
            "handlebars": "MIT", "angularjs": "MIT", "dompurify": "Apache-2.0 OR MPL-2.0", "vue": "MIT",
            "react": "MIT"}
URL_PATTERNS = [
    (re.compile(r"jquery-ui[.-]?v?(\d+\.\d+\.\d+)", re.I), "jquery-ui"),
    (re.compile(r"jquery[.-]v?(\d+\.\d+\.\d+)(?:\.slim)?(?:\.min)?\.js", re.I), "jquery"),
    (re.compile(r"/jquery@(\d+\.\d+\.\d+)", re.I), "jquery"),
    (re.compile(r"bootstrap(?:@|[./-]v?)(\d+\.\d+\.\d+)", re.I), "bootstrap"),
    (re.compile(r"lodash(?:@|[./-]v?)(\d+\.\d+\.\d+)", re.I), "lodash"),
    (re.compile(r"moment(?:@|[./-]v?)(\d+\.\d+\.\d+)", re.I), "moment"),
    (re.compile(r"angular(?:js)?(?:@|[./-]v?)(1\.\d+\.\d+)", re.I), "angularjs"),
    (re.compile(r"handlebars(?:@|[./-]v?)(\d+\.\d+\.\d+)", re.I), "handlebars"),
    (re.compile(r"vue(?:@|[./-]v?)(\d+\.\d+\.\d+)", re.I), "vue"),
]


def _v(s: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3]) or (0,)


class _Tags(HTMLParser):
    def __init__(self, base):
        super().__init__()
        self.base, self.scripts, self.styles = base, [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            self.scripts.append({"src": urljoin(self.base, a["src"]) if a.get("src") else None,
                                 "integrity": a.get("integrity"), "crossorigin": a.get("crossorigin")})
        elif tag == "link" and "stylesheet" in (a.get("rel") or "").lower() and a.get("href"):
            self.styles.append({"src": urljoin(self.base, a["href"]), "integrity": a.get("integrity")})


def inventory_from_html(html: str, base: str) -> dict:
    p = _Tags(base)
    try:
        p.feed(html[:2_000_000])
    except Exception:                               # malformed HTML: whatever was parsed so far
        pass
    return {"scripts": p.scripts[:200], "styles": p.styles[:200], "libraries": {}, "resources": []}


def _host(url):
    return (urlsplit(url).hostname or "").lower() if url else ""


def _first_party(host: str, site: str) -> bool:
    return host == site or host.endswith("." + site) or site.endswith("." + host)


def audit(site_url: str, inventories: list[dict]) -> tuple[list[CheckResult], dict]:
    site = _host(site_url)
    scripts, styles, resources, libs = {}, {}, set(), {}
    for inv in inventories:
        for s in inv.get("scripts") or []:
            if s.get("src"):
                scripts.setdefault(s["src"], {**s, "_page": inv.get("_page")})
        for s in inv.get("styles") or []:
            if s.get("src"):
                styles.setdefault(s["src"], {**s, "_page": inv.get("_page")})
        resources.update(r for r in inv.get("resources") or [] if isinstance(r, str))
        for k, v in (inv.get("libraries") or {}).items():
            libs.setdefault(k, {"version": v, "source": "runtime"})
    for src in list(scripts) + list(styles):
        for rx, name in URL_PATTERNS:
            m = rx.search(src)
            if m:
                libs.setdefault(name, {"version": m.group(1), "source": src})
                break
    hosts: dict[str, int] = {}
    for u in set(scripts) | set(styles) | resources:
        h = _host(u)
        if h and not _first_party(h, site):
            hosts[h] = hosts.get(h, 0) + 1

    third, vuln, lic = [], [], []
    for src, s in scripts.items():
        h = _host(src)
        if h and not _first_party(h, site) and not s.get("integrity"):
            third.append(Finding("third_party_assets", "Third-party script without integrity check", "Assets",
                                 MEDIUM, s.get("_page") or site_url,
                                 f"A script is loaded from {h} without Subresource Integrity, so a compromise of "
                                 "that host would run its code on this site.",
                                 "Add integrity= and crossorigin= attributes, or self-host the script.",
                                 evidence=src[:300], locations=[{"page": s.get("_page") or site_url,
                                                                 "where": f"<script src={src[:200]}>"}]))
    for src, s in styles.items():
        h = _host(src)
        if h and not _first_party(h, site) and not s.get("integrity"):
            third.append(Finding("third_party_assets", "Third-party stylesheet without integrity check", "Assets", LOW,
                                 site_url, f"A stylesheet is loaded from {h} without Subresource Integrity.",
                                 "Add integrity= and crossorigin= attributes, or self-host it.", evidence=src[:300]))
    if hosts:
        third.append(Finding("third_party_assets", "Third-party hosts contacted", "Assets", INFO, site_url,
                             f"The pages load resources from {len(hosts)} other host(s): "
                             + ", ".join(sorted(hosts)[:15]) + ("…" if len(hosts) > 15 else ""),
                             "Review each third party: privacy, availability and supply-chain risk.",
                             evidence=", ".join(f"{h} ({n})" for h, n in sorted(hosts.items())[:30])))
    for name, info in sorted(libs.items()):
        ver = _v(info["version"])
        for fixed, sev, advisory in ADVISORIES.get(name, []):
            if ver < _v(fixed) and not (name == "bootstrap" and fixed == "3.4.1" and ver >= (4,)):
                vuln.append(Finding("vulnerable_components", f"Vulnerable {name} {info['version']}", "Assets", sev,
                                    site_url, f"{name} {info['version']} is affected by {advisory}.",
                                    f"Upgrade {name} to {fixed if fixed not in ('999', '2.999') else 'a supported release'} "
                                    "or later.", evidence=f"Detected from {info['source'][:200]}"))
                break
        lic.append(Finding("licences", f"{name} {info['version']}: {LICENCES.get(name, 'licence unknown')}", "Assets",
                           INFO, site_url, f"Front-end component {name} {info['version']} "
                           f"({LICENCES.get(name, 'licence not in WebCheck’s table; check it')}).",
                           "Keep an inventory of front-end components and their licences.",
                           evidence=f"Detected from {info['source'][:200]}"))
    data = {"libraries": libs, "third_party_hosts": hosts, "scripts": len(scripts), "stylesheets": len(styles)}
    checks = [CheckResult("third_party_assets", "Third-party resources", "Assets", status_from_findings(third),
                          f"{len(scripts)} script(s), {len(styles)} stylesheet(s), {len(hosts)} third-party host(s)",
                          third, tested=len(scripts) + len(styles)),
              CheckResult("vulnerable_components", "Known-vulnerable front-end components", "Assets",
                          status_from_findings(vuln),
                          f"{len(libs)} component(s) identified; checked against WebCheck's curated advisory list",
                          vuln, tested=len(libs)),
              CheckResult("licences", "Front-end component licences", "Assets", "passed",
                          f"{len(libs)} component(s)", lic, tested=len(libs))]
    return checks, data
