"""M1.6: the health score formula (pure functions, no database)."""
import pytest

from webcheck.scoring import CATEGORIES, PER_TYPE_CAP, SCORE_VERSION, SEVERITY_POINTS, compute, grade

ALL_CHECKS = [
    {"check_id": "availability", "category": "Availability", "status": "passed"},
    {"check_id": "response_time", "category": "Availability", "status": "passed"},
    {"check_id": "page_title", "category": "SEO", "status": "passed"},
    {"check_id": "alt_text", "category": "Accessibility", "status": "passed"},
    {"check_id": "header_csp", "category": "Security", "status": "passed"},
    {"check_id": "broken_links", "category": "Links", "status": "passed"},
    {"check_id": "broken_images", "category": "Images", "status": "passed"},
]


def result(findings=(), state="available", checks=None, cancelled=False):
    return {"availability": {"state": state, "state_label": state.replace("_", " ")}, "cancelled": cancelled,
            "checks": ALL_CHECKS if checks is None else checks, "findings": list(findings)}


def f(check_id, category, severity, issue_type="x", url="https://e.com/"):
    return {"check_id": check_id, "category": category, "severity": severity, "issue_type": issue_type, "url": url}


def cat(score, key):
    return next(c for c in score["categories"] if c["key"] == key)


def test_weights_add_up_to_100_and_are_documented():
    assert sum(c[2] for c in CATEGORIES) == 100
    import webcheck.scoring as s
    for _, label, weight, *_ in CATEGORIES:
        assert label in s.__doc__ and str(weight) in s.__doc__


def test_a_clean_scan_scores_100():
    s = compute(result())
    assert s["score"] == 100 and s["grade"] == "Excellent" and s["version"] == SCORE_VERSION
    assert all(c["measured"] and c["score"] == 100 and c["deductions"] == [] for c in s["categories"])


@pytest.mark.parametrize("sev", ["critical", "high", "medium", "low"])
def test_each_severity_costs_its_points(sev):
    s = compute(result([f("page_title", "SEO", sev, "Missing page title")]))
    assert cat(s, "seo")["score"] == 100 - SEVERITY_POINTS[sev]
    assert cat(s, "seo")["deductions"] == [{"issue_type": "Missing page title", "severity": sev,
                                            "count": 1, "points": SEVERITY_POINTS[sev]}]


def test_informational_notes_cost_nothing():
    s = compute(result([f("broken_links", "Links", "info", "Link check limit reached")] * 5))
    assert s["score"] == 100


def test_one_issue_type_is_capped():
    many = [f("alt_text", "Accessibility", "low", "Images missing alt attribute", url=f"https://e.com/{i}")
            for i in range(40)]
    c = cat(compute(result(many)), "accessibility")
    assert c["score"] == 100 - SEVERITY_POINTS["low"] * PER_TYPE_CAP
    assert c["deductions"][0]["count"] == 40


def test_category_never_goes_below_zero():
    worst = [f("broken_links", "Links", "critical", f"type {i}") for i in range(5)]
    assert cat(compute(result(worst)), "content")["score"] == 0


def test_overall_is_the_weighted_average():
    s = compute(result([f("page_title", "SEO", "medium", "a"), f("page_title", "SEO", "medium", "b")]))
    # SEO 80 (weight 15), every other category 100: (85*100 + 15*80) / 100 = 97 (medium: no cap)
    assert s["score"] == round((85 * 100 + 15 * 80) / 100)


def test_open_high_or_critical_findings_cap_the_score():
    """Version 2 (QA phase): the demo shop with nine High security findings scored 92, "Excellent"."""
    s = compute(result([f("page_title", "SEO", "high", "a"), f("page_title", "SEO", "high", "b")]))
    assert s["version"] == 3 and s["score"] == 69 and s["grade"] == "Needs work" and "Capped at 69" in s["explanation"]
    s = compute(result([f("xss_indicators", "Security", "high", "x")]))        # an extended check counts too
    assert s["score"] == 74 and cat(s, "seo")["score"] == 100
    s = compute(result([f("sqli_indicators", "Security", "critical", "y")]))
    assert s["score"] == 49 and s["grade"] == "Poor"
    assert compute(result([f("page_title", "SEO", "low", "z")]))["score"] > 74         # no cap below high
    nine = compute(result([f("xss_indicators", "Security", "high", f"x{i}") for i in range(9)]))
    assert nine["score"] == 50 and "Capped at 50: 9 high-severity findings" in nine["explanation"]   # not 74


def test_performance_uses_response_time_findings_only():
    s = compute(result([f("response_time", "Availability", "medium", "Very slow response")]))
    assert cat(s, "performance")["score"] == 90 and cat(s, "availability")["score"] == 100


def test_unavailable_site_scores_zero_and_measures_nothing_else():
    checks = [{"check_id": "availability", "category": "Availability", "status": "failed"},
              {"check_id": "broken_links", "category": "Links", "status": "skipped"},
              {"check_id": "security_headers", "category": "Security", "status": "skipped"}]
    s = compute(result([f("availability", "Availability", "critical", "Website unreachable")],
                       state="connection_failure", checks=checks))
    assert s["score"] == 0 and s["grade"] == "Poor"
    assert cat(s, "availability")["score"] == 0 and "not available" in cat(s, "availability")["explanation"]
    others = [c for c in s["categories"] if c["key"] != "availability"]
    assert all(not c["measured"] and c["score"] is None for c in others)


def test_categories_whose_checks_did_not_run_are_left_out_not_invented():
    checks = [c for c in ALL_CHECKS if c["category"] not in ("Links", "Images")]
    s = compute(result([f("page_title", "SEO", "medium", "a")], checks=checks))
    content = cat(s, "content")
    assert not content["measured"] and content["score"] is None
    assert s["score"] == round((70 * 100 + 15 * 90) / 85)            # weights rescaled over measured ones
    assert "Not measured: Links & images" in s["explanation"]


def test_cancelled_scans_are_not_scored():
    assert compute(result(cancelled=True)) is None
    assert compute({}) is None


@pytest.mark.parametrize("score, label", [(100, "Excellent"), (90, "Excellent"), (89, "Good"), (75, "Good"),
                                          (74, "Needs work"), (50, "Needs work"), (49, "Poor"), (0, "Poor"),
                                          (None, None)])
def test_grades(score, label):
    assert grade(score) == label


def test_real_scan_of_the_fixture_site(scan_result):
    s = compute(scan_result)
    assert 0 <= s["score"] <= 100 and all(c["measured"] for c in s["categories"])
    # every deduction is backed by findings of that issue type in the scan
    types = {(x["issue_type"], x["severity"]) for x in scan_result["findings"]}
    for c in s["categories"]:
        for d in c["deductions"]:
            assert (d["issue_type"], d["severity"]) in types
    assert cat(s, "content")["score"] < 100           # the fixture has broken links and images
    assert cat(s, "seo")["score"] < 100               # and missing titles
