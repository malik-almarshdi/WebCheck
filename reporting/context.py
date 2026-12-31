"""Report content shared by the HTML and PDF reports (Phase 9). Built only from a stored scan result and the
data saved with it (evidence, reviews, the comparison with the previous scan): nothing is invented."""
from __future__ import annotations

from scanner import catalogue

METHODOLOGY = ("Testing practices aligned with ISTQB principles and OWASP security guidance. "
               "WebCheck is not certified by ISTQB or OWASP, and this report is not a certification.")
LIMITATIONS = [
    "Automated checks find common, observable problems; they are not a full security audit or penetration test.",
    "Checks marked 'partial' collect indicators that a person must confirm; 'manual' items were not decided.",
    "Only GET, HEAD and OPTIONS requests are sent unless data-changing API tests were explicitly allowed.",
    "Known-vulnerable components are matched against WebCheck's curated advisory list, not a complete database.",
    "Results describe the website at the time of the scan.",
]


def risk_rating(counts: dict) -> tuple[str, str]:
    if counts.get("critical"):
        return "Critical", "At least one critical issue needs immediate attention."
    if counts.get("high"):
        return "High", "High-severity issues were found; fix them before the next release."
    if counts.get("medium"):
        return "Medium", "Medium-severity issues were found; plan fixes."
    if counts.get("low"):
        return "Low", "Only low-severity issues were found."
    return "Minimal", "No issues above informational were found by the checks that ran."


def report_context(result: dict, *, changes=None, reviews=None, evidence=None, org_name=None, scan_id=None,
                   brand=None) -> dict:
    from webcheck.store import fingerprint
    reviews = reviews or {}
    counts = result.get("summary", {}).get("severity_counts", {})
    rating, rating_text = risk_rating(counts)
    findings = []
    for f in result.get("findings", []):
        fp = fingerprint(f)
        findings.append({**f, "fingerprint": fp, "review": reviews.get(fp),
                         "automation": catalogue.describe(f.get("check_id", ""))["automation"],
                         "owasp": catalogue.describe(f.get("check_id", ""))["owasp_top10"]})
    top = [f for f in findings if f["severity"] in ("critical", "high")][:8]
    coverage = result.get("coverage") or catalogue.coverage(result.get("checks", []))
    by_auto = {k: sum(1 for c in coverage if c["automation"] == k) for k in ("automated", "partial", "manual")}
    brand = brand or {}
    product = "WebCheck" + (f" {brand['suffix']}" if brand.get("suffix") else "")
    return {"result": result, "scan_id": scan_id, "org_name": org_name, "product": product,
            "tagline": brand.get("tagline"), "rating": rating, "rating_text": rating_text,
            "counts": counts, "findings": findings, "top": top, "coverage": coverage, "coverage_counts": by_auto,
            "extended": result.get("extended") or {}, "changes": changes, "evidence": evidence or [],
            "methodology": METHODOLOGY, "limitations": LIMITATIONS}
