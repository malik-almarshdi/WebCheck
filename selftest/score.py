"""Score WebCheck's results on the benchmark shop against the ground truth (selftest/ground_truth.json).

    python selftest/score.py VULNERABLE_RESULT.json FIXED_RESULT.json [--out score.json]

The vulnerable result measures detection (true positives and false negatives); the fixed twin measures false
positives: anything reported there above "info" that is not explained by the environment (plain HTTP on
loopback) is a false positive, because the defect it would point to has been removed.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _matches(f: dict, rule) -> bool:
    check, issue, url = rule
    return ((check == "*" or f.get("check_id") == check) and issue.lower() in (f.get("issue_type") or "").lower()
            and url in (f.get("url") or "") + " " + " ".join(str(loc.get("page", "")) for loc in f.get("locations") or []))


def score(vuln: dict, fixed: dict, truth: dict) -> dict:
    vf = [f for f in vuln.get("findings", []) if f.get("severity") != "info"]
    ff = [f for f in fixed.get("findings", []) if f.get("severity") != "info"]
    env_rules = [r for e in truth.get("environmental", []) for r in e["match"]]
    rows = []
    for d in truth["defects"]:
        hits = [[f for f in vf if _matches(f, r)] for r in d["expect"]]
        detected = all(hits) if d.get("all") else any(hits)
        found = [f for h in hits for f in h]
        sev = max((SEV_RANK[f["severity"]] for f in found), default=None)
        still = any(_matches(f, r) for f in ff for r in d["expect"])
        rows.append({"id": d["id"], "in_scope": d["in_scope"], "detected": detected,
                     "reported_severity": next((k for k, v in SEV_RANK.items() if v == sev), None),
                     "expected_severity": d["severity"],
                     "severity_delta": (sev - SEV_RANK[d["severity"]]) if sev is not None else None,
                     "findings": sorted({f"{f['check_id']}: {f['issue_type']}" for f in found})[:5],
                     "still_reported_when_fixed": still})
    explained = lambda f: any(_matches(f, r) for r in env_rules)      # noqa: E731
    fps = [{"check_id": f["check_id"], "issue_type": f["issue_type"], "severity": f["severity"], "url": f["url"],
            "description": f.get("description", "")[:200]} for f in ff if not explained(f)]
    in_scope = [r for r in rows if r["in_scope"]]
    tp = sum(r["detected"] for r in in_scope)
    return {
        "planted_in_scope": len(in_scope), "detected_in_scope": tp,
        "recall_in_scope": round(tp / len(in_scope), 3) if in_scope else None,
        "planted_out_of_scope": len(rows) - len(in_scope),
        "detected_out_of_scope": sum(r["detected"] for r in rows if not r["in_scope"]),
        "severity_exact": sum(1 for r in in_scope if r["severity_delta"] == 0),
        "severity_within_one": sum(1 for r in in_scope if r["severity_delta"] is not None
                                   and abs(r["severity_delta"]) <= 1),
        "false_positives_on_fixed_twin": len(fps), "false_positive_findings": fps,
        "findings_vulnerable": len(vf), "findings_fixed": len(ff),
        "defects": rows,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("vulnerable")
    ap.add_argument("fixed")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    with open(os.path.join(os.path.dirname(__file__), "ground_truth.json"), encoding="utf-8") as f:
        truth = json.load(f)
    with open(a.vulnerable, encoding="utf-8") as f:
        vuln = json.load(f)
    with open(a.fixed, encoding="utf-8") as f:
        fixed = json.load(f)
    out = score(vuln, fixed, truth)
    text = json.dumps(out, indent=2)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
