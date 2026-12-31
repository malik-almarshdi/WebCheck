"""Passive security-header review.

Missing headers are reported as hardening *warnings* (Low severity), never as
confirmed vulnerabilities: their absence only means a browser defence is not
switched on. This is not a security audit.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from .findings import INFO, LOW, SKIPPED, CheckResult, Finding, status_from_findings

HEADERS = [
    {
        "id": "csp",
        "header": "Content-Security-Policy",
        "name": "Content-Security-Policy",
        "why": "Without a CSP, the browser has no extra layer limiting which scripts and resources may load, "
               "which reduces protection against cross-site scripting (XSS).",
        "fix": "Start with a report-only policy, e.g. Content-Security-Policy-Report-Only: default-src 'self', "
               "review the reports, then enforce it.",
    },
    {
        "id": "hsts",
        "header": "Strict-Transport-Security",
        "name": "Strict-Transport-Security (HSTS)",
        "why": "Without HSTS, browsers may still try plain HTTP first, leaving room for downgrade attacks.",
        "fix": "On HTTPS responses send: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    {
        "id": "xcto",
        "header": "X-Content-Type-Options",
        "name": "X-Content-Type-Options",
        "why": "Without it, some browsers may 'sniff' content types and treat files differently from how they "
               "were served.",
        "fix": "Send: X-Content-Type-Options: nosniff",
    },
    {
        "id": "xfo",
        "header": "X-Frame-Options",
        "name": "X-Frame-Options",
        "why": "Without frame protection, other sites can embed your pages in an iframe (clickjacking risk).",
        "fix": "Send: X-Frame-Options: SAMEORIGIN, or use CSP frame-ancestors 'self'.",
    },
]


def check_security_headers(final_url: str, headers: dict) -> list[CheckResult]:
    lower = {k.lower(): v for k, v in (headers or {}).items()}
    is_https = urlsplit(final_url).scheme == "https"
    csp = lower.get("content-security-policy", "")
    checks = []
    for spec in HEADERS:
        check = CheckResult(f"header_{spec['id']}", spec["name"], "Security")
        value = lower.get(spec["header"].lower())
        if value:
            check.summary = f"Present: {value[:120]}"
        elif spec["id"] == "hsts" and not is_https:
            check.findings.append(Finding(
                check.check_id, "HSTS not applicable (no HTTPS)", "Security", INFO, final_url,
                "HSTS only takes effect over HTTPS, and this site is served over HTTP.",
                "Enable HTTPS first, then add the Strict-Transport-Security header.",
                locations=[{"page": final_url, "where": "HTTP response headers of this page"}],
            ))
            check.summary = "Not applicable over HTTP"
            check.tested = 0          # nothing to judge without HTTPS: never "passed" (final verification)
        elif spec["id"] == "xfo" and "frame-ancestors" in csp.lower():
            check.summary = "Covered by CSP frame-ancestors"
        else:
            check.findings.append(Finding(
                check.check_id, f"Missing {spec['header']} header", "Security", LOW, final_url,
                spec["why"] + " (Hardening recommendation — not a confirmed vulnerability.)",
                spec["fix"], evidence="Header not present in response",
                locations=[{"page": final_url, "where": "HTTP response headers of this page"}],
            ))
            check.summary = "Missing"
        check.status = status_from_findings(check.findings)
        if check.tested == 0:
            check.status = SKIPPED    # the Info note stays with the check; HTTPS itself is judged by "HTTPS in use"
        checks.append(check)
    return checks
