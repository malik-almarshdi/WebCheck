"""Score WebCheck on the blind benchmark (selftest/blind/): an app and ground truth written by an author who did
not see WebCheck's checks or wording. Matching is by defect class and path only:

* WebCheck check ids are mapped to the blind ground truth's classes (CLASS_OF below, fixed before the blind
  scan was run). A defect counts as detected when a finding of its class names its path (or, for site-wide
  classes such as headers and cookies, anywhere on the site).
* A hard negative counts as a false positive when a finding of its class names its path.
* Findings that match no defect are listed as "unmatched" for manual classification (they may be real issues the
  author did not plant, or false positives); this script does not decide them.

    python selftest/score_blind.py RESULT.json[,MORE.json] [--out blind-score.json]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from urllib.parse import urlsplit

CLASS_OF = {
    "xss_indicators": "xss", "xss_signed_in": "xss",
    "sqli_indicators": "sqli", "sqli_signed_in": "sqli",
    "csrf_indicators": "csrf",
    "access_control": "access_control", "api_auth": "access_control",
    "security_headers": "headers", "header_csp": "headers", "header_hsts": "headers", "header_xcto": "headers",
    "header_xfo": "clickjacking", "transport_security": "headers",
    "cookie_attributes": "cookies", "session_security": "cookies",
    "information_disclosure": "info_disclosure", "error_handling": "info_disclosure",
    "vulnerable_components": "outdated_component",
    "third_party_assets": "sri",
    "broken_links": "broken_link", "browser_navigation": "broken_link",
    "broken_images": "broken_image",
    "alt_text": "accessibility", "forms": "accessibility",
    "page_title": "seo", "meta_description": "seo", "js_rendering": "seo",
    "response_time": "performance", "api_performance": "performance",
    "api_contract": "api_contract", "api_spec": "api_contract",
    "api_errors": "api_error_handling",
    "cors": "cors", "exposed_files": "info_disclosure", "open_redirect": "open_redirect",
    "page_speed": "performance",
    "browser_console": "other", "browser_network": "other", "responsive_layout": "accessibility",
    "https": "headers", "licences": "other",
    # QA phase: check ids added to WebCheck after the blind benchmark was scored (the ground truth is unchanged)
    "sqli_boolean": "sqli", "dom_xss": "xss", "idor": "idor", "login_rate_limit": "rate_limiting",
}
# classes whose finding is legitimately reported once for the site (headers on the start page, a library loaded
# on every page). info_disclosure is NOT site-wide: a version banner must not count as finding an exposed .env
SITE_WIDE = {"headers", "clickjacking", "cookies", "outdated_component"}
SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _paths(f: dict) -> set[str]:
    out = {urlsplit(f.get("url") or "").path or "/"}
    for loc in f.get("locations") or []:
        if loc.get("page"):
            out.add(urlsplit(str(loc["page"])).path or "/")
    return {p.rstrip("/") or "/" for p in out}


def _class(f: dict) -> str | None:
    c = CLASS_OF.get(f.get("check_id"))
    if f.get("check_id") == "forms" and "HTTP" in (f.get("issue_type") or ""):
        return "mixed_content" if "submits" in (f.get("issue_type") or "") else "headers"
    if f.get("check_id") == "api_errors" and "stack trace" in (f.get("issue_type") or "").lower():
        return "info_disclosure"
    if f.get("check_id") == "header_csp" and "frame" in (f.get("description") or "").lower():
        return "clickjacking"
    return c


def _path_match(defect_path: str, found: set[str]) -> bool:
    """Exact path, a templated path (/api/rooms/{id} ~ /api/rooms/1), or the page holding a form whose action is
    the defect path (/account for POST /account/email); never "/" as a parent of everything."""
    import re
    rx = re.compile("^" + re.sub(r"\\{[^}]+\\}", "[^/]+", re.escape(defect_path)) + "$")
    for p in found:
        if p == defect_path or rx.match(p) or (p != "/" and defect_path.startswith(p + "/")):
            return True
    return False


def score(result: dict, truth: dict) -> dict:
    findings = [f for f in result.get("findings", []) if f.get("severity") != "info"]
    used = set()
    rows = []
    for d in truth["defects"]:
        path = (d.get("path") or "/").rstrip("/") or "/"
        hits = [i for i, f in enumerate(findings) if _class(f) == d["class"]
                and (d["class"] in SITE_WIDE or _path_match(path, _paths(f)))]
        used.update(hits)
        sev = max((SEV[findings[i]["severity"]] for i in hits), default=None)
        rows.append({"id": d["id"], "class": d["class"], "path": d.get("path"), "detected": bool(hits),
                     "expected_severity": d.get("severity"),
                     "reported_severity": next((k for k, v in SEV.items() if v == sev), None),
                     "findings": sorted({f"{findings[i]['check_id']}: {findings[i]['issue_type']}" for i in hits})[:4]})
    fps = []
    for n in truth.get("hard_negatives", []):
        path = (n.get("path") or "/").rstrip("/") or "/"
        bad = [f for f in findings if _class(f) == n["class"] and n["class"] not in SITE_WIDE and path in _paths(f)]
        if bad:
            fps.append({"id": n["id"], "class": n["class"], "path": n.get("path"),
                        "findings": sorted({f"{f['check_id']}: {f['issue_type']}" for f in bad})})
    unmatched = [{"check_id": f["check_id"], "issue_type": f["issue_type"], "severity": f["severity"],
                  "url": f["url"]} for i, f in enumerate(findings) if i not in used]
    det = [r for r in rows if r["detected"]]
    by_class: dict[str, list] = {}
    for r in rows:
        by_class.setdefault(r["class"], []).append(r["detected"])
    return {"defects": len(rows), "detected": len(det), "recall": round(len(det) / len(rows), 3) if rows else None,
            "by_class": {k: f"{sum(v)}/{len(v)}" for k, v in sorted(by_class.items())},
            "hard_negatives": len(truth.get("hard_negatives", [])), "hard_negatives_flagged": len(fps),
            "false_positives_on_hard_negatives": fps,
            "severity_exact": sum(1 for r in det if r["reported_severity"] == r["expected_severity"]),
            "severity_within_one": sum(1 for r in det if r["expected_severity"] in SEV and r["reported_severity"]
                                       and abs(SEV[r["reported_severity"]] - SEV[r["expected_severity"]]) <= 1),
            "unmatched_findings": unmatched, "rows": rows}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("results")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    with open(os.path.join(os.path.dirname(__file__), "blind", "ground_truth.json"), encoding="utf-8") as f:
        truth = json.load(f)
    merged = {"findings": []}
    for p in a.results.split(","):
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                merged["findings"] += json.load(f).get("findings", [])
    out = score(merged, truth)
    text = json.dumps(out, indent=2)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
