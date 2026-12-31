"""Website Health Score, 0–100 (M1.6). Deterministic and fully explained.

The score is computed only from what the scanner actually checked and found.
Nothing is estimated: a category whose checks did not run is reported as
"not measured" and left out, never given a made-up value.

Categories and weights (they add up to 100)
-------------------------------------------
=================  ======  =====================================================
Category           Weight  Comes from (scanner check)
=================  ======  =====================================================
Availability         30    ``availability``: could the start page be loaded,
                           redirects, HTTPS reachability, server errors
Performance          15    ``response_time``: start-page response time
                           (Low ≥ 3 s, Medium ≥ 8 s)
SEO                  15    ``page_title``, ``meta_description``, ``js_rendering``
Accessibility        15    ``alt_text``: images without an alt attribute
Security headers     10    ``https`` and ``header_*`` (CSP, HSTS, nosniff,
                           frame protection)
Links & images       15    ``broken_links``, ``broken_images``
=================  ======  =====================================================

Category score
--------------
Each category starts at 100 and loses points for each finding in it:
critical 40, high 25, medium 10, low 3, informational 0. One issue type can
cost at most ``2 ×`` its severity's points (so 40 images without alt text
weigh like 2, not 40), and a category never goes below 0.

Overall score
-------------
* Website unavailable during the scan (any state other than "available"):
  the score is 0. Availability is 0, and every other category is "not
  measured", because the scanner does not judge a site it could not load.
* Otherwise: the weighted average of the measured categories, rounded, with
  the weights of measured categories rescaled to 100.

Grades: 90–100 Excellent, 75–89 Good, 50–74 Needs work, 0–49 Poor.

Cap for open severe findings (version 2, QA phase)
--------------------------------------------------
The categories above cover quality checks; the security probes, browser, API and asset checks are not in them.
Version 1 could therefore call a site with nine High security findings "Excellent" (92/100: the demo shop with
planted defects). From version 2 the overall score is capped while the scan reports any finding, from any check, at High (at
most 74, "Needs work", 5 lower for each further High, never below 50) or Critical (at most 49, "Poor", 5 lower
for each further Critical); the explanation says so. Review statuses (false
positive, accepted risk) are not taken into account (independent review QA-10). Category scores are unchanged.

The score covers only these checks (by check id). The extended checks (safe probes, browser, API and
asset audit) appear with their own results and in the report's risk rating, not in the score.

Cancelled or partial scans are not scored. ``SCORE_VERSION`` is stored with
every score, so a future change of the formula never silently changes the
meaning of old scores; history does not compare scores of different versions.

Version 3 (final verification pass): a check that tested nothing (no pages, images, links…) is "Not
tested", so a category whose checks all had nothing to test is "not measured" instead of scoring 100.
"""
from __future__ import annotations

SCORE_VERSION = 3
CAPS = {"critical": 49, "high": 74}          # the most the overall score can be with one such finding


def cap_for(severity: str, count: int) -> int:
    """5 points lower for each further finding of that severity, so nine Highs and one High do not look alike
    (all four demo sites scored 74 with a flat cap): High 74 → 50 at the lowest, Critical 49 → 0."""
    floor = 50 if severity == "high" else 0
    return max(floor, CAPS[severity] - 5 * (count - 1))
SEVERITY_POINTS = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}
PER_TYPE_CAP = 2          # an issue type costs at most 2 × its severity's points

# Score v1 covers exactly the checks in the table above, by check id. The extended checks (Phases 5–8:
# probes, browser, API, assets) are reported with their own results and the report's risk rating; they do not
# silently change what a v1 score means.
_SEO = ("page_title", "meta_description", "js_rendering")
_CONTENT = ("broken_links", "broken_images")


def _security_header(check_id) -> bool:
    return check_id in ("https", "security_headers") or str(check_id or "").startswith("header_")


CATEGORIES = [
    # key, label, weight, finding filter, which checks must have run for it to be "measured"
    ("availability", "Availability", 30,
     lambda f: f.get("check_id") == "availability", lambda c: c.get("check_id") == "availability"),
    ("performance", "Performance", 15,
     lambda f: f.get("check_id") == "response_time", lambda c: c.get("check_id") == "response_time"),
    ("seo", "SEO", 15, lambda f: f.get("check_id") in _SEO, lambda c: c.get("check_id") in _SEO),
    ("accessibility", "Accessibility", 15,
     lambda f: f.get("check_id") == "alt_text", lambda c: c.get("check_id") == "alt_text"),
    ("security", "Security headers", 10,
     lambda f: _security_header(f.get("check_id")), lambda c: _security_header(c.get("check_id"))),
    ("content", "Links & images", 15,
     lambda f: f.get("check_id") in _CONTENT, lambda c: c.get("check_id") in _CONTENT),
]
assert sum(c[2] for c in CATEGORIES) == 100

GRADES = [(90, "Excellent"), (75, "Good"), (50, "Needs work"), (0, "Poor")]
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def grade(score: int | None) -> str | None:
    if score is None:
        return None
    return next(label for floor, label in GRADES if score >= floor)


def _deductions(findings: list[dict]) -> tuple[int, list[dict]]:
    by_type: dict[tuple[str, str], int] = {}
    for f in findings:
        key = (f.get("issue_type", ""), f.get("severity", "info"))
        by_type[key] = by_type.get(key, 0) + 1
    rows, total = [], 0
    for (issue_type, severity), count in by_type.items():
        each = SEVERITY_POINTS.get(severity, 0)
        if not each:
            continue
        points = min(each * count, each * PER_TYPE_CAP)
        total += points
        rows.append({"issue_type": issue_type, "severity": severity, "count": count, "points": points})
    rows.sort(key=lambda r: (-r["points"], SEVERITY_ORDER.index(r["severity"]), r["issue_type"]))
    return total, rows


def compute(result: dict) -> dict | None:
    """Score one finished scan result. Returns None for cancelled scans (partial results)."""
    if not result or result.get("cancelled"):
        return None
    findings = result.get("findings") or []
    checks = result.get("checks") or []
    availability = result.get("availability") or {}
    site_up = availability.get("state") == "available"

    categories = []
    for key, label, weight, f_filter, c_filter in CATEGORIES:
        ran = any(c_filter(c) and c.get("status") != "skipped" for c in checks)
        measured = ran and (site_up or key == "availability")
        cat_findings = [f for f in findings if f_filter(f)]
        lost, rows = _deductions(cat_findings)
        if not measured:
            nothing = any(c_filter(c) and str(c.get("summary", "")).startswith("Not tested") for c in checks)
            score, why = None, "Not measured: the website was not available, so this was not checked." if not site_up \
                else "Not measured: nothing to measure in this scan (no pages, images or links of this kind)." \
                if nothing else "Not measured: this check did not run in this scan."
        elif key == "availability" and not site_up:
            score = 0
            why = f"The website was not available during the scan ({availability.get('state_label') or availability.get('state') or 'unknown state'})."
        else:
            score = max(0, 100 - lost)
            why = "No problems found." if not rows else \
                f"{len(rows)} kind{'s' if len(rows) != 1 else ''} of problem cost {min(lost, 100)} point{'s' if lost != 1 else ''}."
        categories.append({"key": key, "label": label, "weight": weight, "measured": measured, "score": score,
                           "deductions": rows if measured else [], "explanation": why})

    measured = [c for c in categories if c["measured"]]
    if not site_up:
        overall = 0
        explanation = ("The website was not available during the scan, so the score is 0. "
                       "Other categories could not be measured.")
    else:
        total_weight = sum(c["weight"] for c in measured)
        overall = round(sum(c["score"] * c["weight"] for c in measured) / total_weight) if total_weight else None
        skipped = [c["label"] for c in categories if not c["measured"]]
        explanation = f"Weighted average of {len(measured)} measured categor{'y' if len(measured) == 1 else 'ies'}."
        if skipped:
            explanation += f" Not measured: {', '.join(skipped)}."
        for sev in ("critical", "high"):
            n = sum(1 for f in findings if f.get("severity") == sev)
            if n and overall is not None and overall > cap_for(sev, n):
                overall = cap_for(sev, n)
                explanation += (f" Capped at {overall}: {n} {sev}-severity finding{'s' if n != 1 else ''} "
                                "reported in this scan (any check, security included; review statuses are not "
                                "taken into account).")
                break
    return {"version": SCORE_VERSION, "score": overall, "grade": grade(overall), "explanation": explanation,
            "categories": categories}
