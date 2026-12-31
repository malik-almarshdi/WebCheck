"""Score a WebCheck result against the Juice Shop ground truth (written before the first scan).

    python selftest/juiceshop/score_juice.py RESULT.json [manual_classification.json] > juiceshop-score.json

A defect counts as detected when a non-info finding has one of its check ids and its URL contains the rule's
text. Every other non-info finding is listed as unmatched; manual_classification.json (optional) labels them
"tp" (a real weakness outside the in-scope list), "dup" (a further finding for a detected defect), "fp" (false
positive) or "env" (true of the lab, not of Juice Shop). Precision is (matched + tp + dup) / classified, and is
only given when every unmatched finding has a label.
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def key(f: dict) -> str:
    """A finding's identity across rounds (the random probe names WebCheck uses are normalised)."""
    import re
    url = re.sub(r"webcheck-(missing|nonexistent)-[0-9a-f]+", r"webcheck-\1-*", f["url"])
    return f"{f['check_id']}|{f['issue_type']}|{url}"


def score(result: dict, labels: dict | None = None) -> dict:
    gt = json.load(open(os.path.join(HERE, "ground_truth.json"), encoding="utf-8"))
    findings = [f for f in result.get("findings", []) if f.get("severity") != "info"]
    rows, used = [], set()
    for d in gt["defects"]:
        rule = d["rule"]
        hits = [f for f in findings if f["check_id"] in rule["check_ids"] and rule["url_contains"] in f["url"]
                and (not rule.get("issue_contains")
                     or any(w in f["issue_type"].lower() for w in rule["issue_contains"]))]
        used.update(key(f) for f in hits)
        rows.append({"id": d["id"], "challenge": d["challenge"], "class": d["class"], "path": d["path"],
                     "severity_truth": d["severity"], "detected": bool(hits),
                     "severity_found": sorted({f["severity"] for f in hits}),
                     "findings": [f"{f['severity']} {f['check_id']}: {f['issue_type']} @ {f['url']}" for f in hits][:5]})
    unmatched = [f for f in findings if key(f) not in used]
    labels = labels or {}
    counts = {"tp": 0, "dup": 0, "fp": 0, "env": 0}
    unlabelled = []
    for f in unmatched:
        lab = labels.get(key(f), {}).get("label")
        if lab in counts:
            counts[lab] += 1
        else:
            unlabelled.append(f)
    detected = sum(r["detected"] for r in rows)
    matched = len(findings) - len(unmatched)
    out = {"benchmark": gt["benchmark"], "in_scope": len(rows), "detected": detected,
           "missed": [r["id"] for r in rows if not r["detected"]],
           "recall_in_scope": round(detected / len(rows), 3) if rows else None,
           "non_info_findings": len(findings), "matched_findings": matched,
           "unmatched_findings": len(unmatched), "manual_labels": counts, "unlabelled": len(unlabelled),
           "rows": rows,
           "unmatched": [{"key": key(f), "severity": f["severity"], "check_id": f["check_id"],
                          "issue_type": f["issue_type"], "url": f["url"],
                          "label": labels.get(key(f), {}).get("label"), "why": labels.get(key(f), {}).get("why")}
                         for f in unmatched]}
    if not unlabelled and findings:
        good = matched + counts["tp"] + counts["dup"]
        judged = good + counts["fp"]               # lab-environment findings are left out of precision
        out["precision"] = round(good / judged, 3) if judged else None
    return out


if __name__ == "__main__":
    res = json.load(open(sys.argv[1], encoding="utf-8"))
    lab = json.load(open(sys.argv[2], encoding="utf-8")) if len(sys.argv) > 2 and os.path.exists(sys.argv[2]) else None
    json.dump(score(res, lab), sys.stdout, indent=1)
    print()
