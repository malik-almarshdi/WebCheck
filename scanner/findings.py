"""Shared data structures for scan findings and check outcomes."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field  # noqa: F401

CRITICAL = "critical"
HIGH = "high"
MEDIUM = "medium"
LOW = "low"
INFO = "info"

SEVERITY_ORDER = [CRITICAL, HIGH, MEDIUM, LOW, INFO]
SEVERITY_LABELS = {
    CRITICAL: "Critical",
    HIGH: "High",
    MEDIUM: "Medium",
    LOW: "Low",
    INFO: "Informational",
}

# Check outcomes
PASSED = "passed"
SKIPPED = "skipped"
FAILED = "failed"
WARNING = "warning"


@dataclass
class Finding:
    check_id: str          # e.g. "broken_links"
    issue_type: str        # human readable, e.g. "Broken internal link"
    category: str          # "Availability" | "Links" | "Images" | "SEO" | "Accessibility" | "Security"
    severity: str
    url: str               # affected URL
    description: str
    solution: str
    source_page: str | None = None   # page where the problem was found (links/images)
    evidence: str | None = None      # short technical detail (status code, header, etc.)
    impact: str | None = None        # why it matters (defaults to the IMPACT catalogue)
    # exact places the problem occurs: [{"page": url, "line": int|None, "snippet": str|None, "where": str|None}]
    locations: list = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity_label"] = SEVERITY_LABELS.get(self.severity, self.severity)
        d["impact"] = self.impact or IMPACT.get(self.issue_type) or IMPACT_BY_CHECK.get(self.check_id, "")
        return d


@dataclass
class CheckResult:
    """Outcome of one high-level check, used for Passed/Failed/Warning totals."""
    check_id: str
    name: str
    category: str
    status: str = PASSED
    summary: str = ""
    findings: list = field(default_factory=list)
    # how many things the check actually tested (pages, requests, parameters, cookies…); None = not counted.
    # A check that tested nothing is never "passed" (final verification pass): it is reported as skipped,
    # "Not tested".
    tested: int | None = None

    def final_status(self) -> str:
        if self.tested == 0 and self.status == PASSED and not self.findings:
            return SKIPPED
        return self.status

    def to_dict(self) -> dict:
        status = self.final_status()
        summary = self.summary
        if status == SKIPPED and self.status == PASSED:
            summary = f"Not tested: nothing to test ({summary})"
        d = {
            "check_id": self.check_id,
            "name": self.name,
            "category": self.category,
            "status": status,
            "summary": summary,
            "issue_count": len(self.findings),
            "automation": _automation(self.check_id),
        }
        if self.tested is not None:
            d["tested"] = self.tested
        return d


def status_from_findings(findings: list[Finding]) -> str:
    """Failed if any Critical/High/Medium finding, Warning if only Low/Info, else Passed."""
    if not findings:
        return PASSED
    if any(f.severity in (CRITICAL, HIGH, MEDIUM) for f in findings):
        return FAILED
    if any(f.severity == LOW for f in findings):
        return WARNING
    return PASSED


# ---------------------------------------------------------------------------
# "Why it matters" – one plain-language explanation per issue type.
# ---------------------------------------------------------------------------
IMPACT = {
    # availability
    "Website unreachable": "Nobody can open the site: visitors, customers and search engines all get an error.",
    "DNS resolution failure": "The domain name does not lead anywhere, so browsers cannot even find the server.",
    "Connection failure": "The server cannot be reached, so the site is down for every visitor.",
    "Website did not respond (timeout)": "Visitors wait and then give up; search engines treat repeated timeouts as downtime.",
    "TLS/SSL certificate problem": "Browsers show a full-page security warning, and most visitors leave immediately.",
    "Persistent server error": "The server keeps failing, so every visitor sees an error page instead of the site.",
    "Temporary server error (not recovered)": "While it lasts, every visitor sees an error page; if it keeps happening the site is effectively down.",
    "Service suspended by the hosting provider": "The hosting account is suspended, so the site is offline until the owner acts.",
    "No live deployment": "The hosting platform has nothing deployed, so the site is offline.",
    "Website still waking up (hosting cold start)": "Visitors who arrive while the app is asleep wait about a minute or see a loading page; many leave.",
    "Slow cold start (hosting sleep)": "The first visitor after a quiet period waits for the app to start, which feels like the site is broken.",
    "Temporary server error recovered": "Intermittent errors mean some visitors randomly see error pages.",
    "Start page not found": "The address people use to reach the site shows a 'not found' error.",
    "Start page returns client error": "The address people use to reach the site shows an error instead of content.",
    "Start page requires authorization": "Visitors without an account cannot see this page, and search engines cannot index it.",
    "Automated access blocked by bot protection": "Search engines, link previews and monitoring tools may also be blocked, and the site could not be analysed.",
    "Rate limited by the server": "The server refuses requests that come too quickly, which can also affect legitimate tools and crawlers.",
    "Redirect to blocked destination": "The site redirects to an internal or private address, which looks like a misconfiguration.",
    "Start URL redirects": "Each redirect adds a network round trip before the page starts loading.",
    "Too many redirects": "Browsers stop with an error, so the page never loads.",
    "Very slow response": "Slow pages lose visitors: about half of mobile users leave a page that takes over 3 seconds.",
    "Slow response": "Slow pages lose visitors and rank lower in search results.",
    "Site not served over HTTPS": "Traffic can be read or changed in transit, and browsers label the site 'Not secure'.",
    "Start URL is not an HTML page": "There are no web pages at this address to analyse.",
    "JavaScript-rendered page": "Content that only appears after JavaScript runs may be missed by some search engines, link previews and assistive tools.",
    # links
    "Broken internal link": "Visitors who click it hit a dead end, and search engines see a sign of poor maintenance.",
    "Broken internal link (server error)": "Visitors who click it see a server error; the target page may be crashing.",
    "Link timed out": "Visitors who click it wait and then get nothing.",
    "Link unreachable": "Visitors who click it get a connection error.",
    "Link requires authorization": "Visitors who are not logged in hit a 'forbidden' page.",
    "Link redirects to blocked destination": "The link leads to an internal or private address that normal visitors cannot reach.",
    "Link not verified (rate limited)": "The server refused the check, so this link's status is unknown.",
    # images
    "Broken image": "Visitors see an empty box or a broken-image icon, which looks unprofessional and hides content.",
    "Image URL does not return an image": "The browser receives an error page instead of a picture, so nothing is displayed.",
    "Image with empty src": "Browsers may request the page itself again, wasting bandwidth, and nothing is displayed.",
    "Image redirects to blocked destination": "The image points to an internal address that visitors cannot load.",
    "Image not verified (rate limited)": "The server refused the check, so this image's status is unknown.",
    # SEO / accessibility
    "Missing page title": "The title is shown in browser tabs, bookmarks and as the headline in search results. Without it, pages look untrustworthy and rank worse.",
    "Empty page title": "Search results and browser tabs show the bare URL instead of a meaningful name.",
    "Duplicate page title": "Search engines and users cannot tell these pages apart in results or tabs.",
    "Long page title": "Search engines cut off long titles, so the important words may not be visible.",
    "Missing meta description": "Search engines invent a snippet from random page text, which usually lowers click-through rates.",
    "Empty meta description": "Search engines invent a snippet from random page text, which usually lowers click-through rates.",
    "Long meta description": "The end of the description is cut off in search results.",
    "Images missing alt attribute": "Screen-reader users (blind and low-vision visitors) get no description of the image; it is also a WCAG accessibility failure and helps image search less.",
}
IMPACT_BY_CHECK = {
    "header_csp": "A Content-Security-Policy limits the damage of cross-site scripting (XSS) by controlling which scripts may run.",
    "header_hsts": "HSTS makes browsers always use HTTPS, preventing downgrade and cookie-theft attacks on public Wi-Fi.",
    "header_xcto": "Without 'nosniff', browsers may interpret files as a different type, which attackers can abuse.",
    "header_xfo": "Without frame protection, other sites can embed your pages invisibly and trick users into clicks (clickjacking).",
    "broken_links": "Broken or unverifiable links frustrate visitors and waste search-engine crawl budget.",
    "broken_images": "Missing images make pages look broken and can hide important content.",
}


def _automation(check_id: str) -> str:
    from .catalogue import CATALOGUE
    entry = CATALOGUE.get(check_id)
    return entry[2] if entry else "automated"


def rebuild_summary(result: dict) -> dict:
    """Recompute severity counts and check totals after more checks were appended (extended engines)."""
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in result.get("findings", []):
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    result["findings"].sort(key=lambda f: (SEVERITY_ORDER.index(f["severity"]), f.get("category", ""), f.get("url", "")))
    checks = result.get("checks", [])
    counted = [c for c in checks if c["status"] != SKIPPED]
    s = result.setdefault("summary", {})
    s.update({"total_issues": sum(v for k, v in counts.items() if k != INFO), "informational": counts[INFO],
              "passed_checks": sum(1 for c in counted if c["status"] == PASSED),
              "failed_checks": sum(1 for c in counted if c["status"] == FAILED),
              "warning_checks": sum(1 for c in counted if c["status"] == WARNING),
              "skipped_checks": sum(1 for c in checks if c["status"] == SKIPPED), "severity_counts": counts})
    return result


def append_checks(result: dict, checks: list) -> dict:
    for c in checks:
        result.setdefault("checks", []).append(c.to_dict())
        result.setdefault("findings", []).extend(f.to_dict() for f in c.findings)
    return rebuild_summary(result)
