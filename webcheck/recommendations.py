"""Deterministic recommendations (M1.7). No external AI service: everything comes from the scan.

For the latest completed scan of a website, findings are grouped by issue type
(informational notes are skipped). Each group becomes one recommendation:

* what      – the issue type and the scanner's description of it
* why       – the scanner's "why it matters" text
* how       – the scanner's fix instructions
* where     – up to MAX_URLS affected URLs (and how many in total)
* priority  – ``score_gain``: how many Health Score points fixing every
              finding of this type would give back, computed by re-scoring the
              scan without them (webcheck/scoring.py). Ties are broken by
              severity, then by how many places are affected.

The same scan always gives the same recommendations, in the same order.
"""
from __future__ import annotations

from webcheck.scoring import SEVERITY_ORDER, compute

MAX_URLS = 5
ISSUE_SEVERITIES = ("critical", "high", "medium", "low")


def recommendations(result: dict, new_fingerprints: set[str] | None = None,
                    fingerprints: list[str] | None = None) -> list[dict]:
    """``fingerprints`` (optional) lines up with result["findings"]; used to mark issues new since last scan."""
    findings = (result or {}).get("findings") or []
    base = compute(result)
    if not findings or base is None or base["score"] is None:
        return []
    groups: dict[str, dict] = {}
    for i, f in enumerate(findings):
        if f.get("severity") not in ISSUE_SEVERITIES:
            continue
        g = groups.setdefault(f.get("issue_type", ""), {
            "issue_type": f.get("issue_type", ""), "category": f.get("category"), "check_id": f.get("check_id"),
            "severity": f.get("severity"), "what": f.get("description") or "", "why": f.get("impact") or "",
            "how": f.get("solution") or "", "urls": [], "count": 0, "is_new": False})
        g["count"] += 1
        if SEVERITY_ORDER.index(f["severity"]) < SEVERITY_ORDER.index(g["severity"]):
            g["severity"] = f["severity"]
        url = f.get("url")
        if url and url not in g["urls"] and len(g["urls"]) < MAX_URLS:
            g["urls"].append(url)
        if new_fingerprints and fingerprints and i < len(fingerprints) and fingerprints[i] in new_fingerprints:
            g["is_new"] = True
    out = []
    for issue_type, g in groups.items():
        without = {**result, "findings": [f for f in findings if f.get("issue_type") != issue_type]}
        after = compute(without)
        g["score_gain"] = max(0, (after["score"] or 0) - base["score"]) if after else 0
        g["more_urls"] = max(0, g["count"] - len(g["urls"]))
        out.append(g)
    out.sort(key=lambda g: (-g["score_gain"], SEVERITY_ORDER.index(g["severity"]), -g["count"], g["issue_type"]))
    for rank, g in enumerate(out, 1):
        g["priority"] = rank
    return out
