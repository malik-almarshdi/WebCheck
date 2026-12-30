"""Website pages and JSON API (M1.4). Every route requires sign-in; access goes by project role
(webcheck/policy.py). ``Forbidden`` from the services becomes HTTP 403 (app-wide handler)."""
from __future__ import annotations

from flask import Blueprint, abort, current_app, flash, jsonify, redirect, render_template, request, url_for

from jobs import JobLimitError, ServerBusyError
from scanner import UnsafeURLError
from webcheck.auth import check_csrf, current_user, login_required
from webcheck.db import DatabaseError
from webcheck.store import scan_public
from webcheck.websites import WebsiteError, start_website_scan, website_public

bp = Blueprint("websites", __name__)


def _svc():
    return current_app.extensions["webcheck_websites"]


def _jobs():
    return current_app.extensions["webcheck_jobs"]


def _site_or_404(website_id, action: str = "website.view"):
    try:
        return _svc().authorize(current_user().id, website_id, action)
    except LookupError:
        abort(404)


def _audit():
    return current_app.extensions.get("webcheck_audit")


def _api_error(message: str, status: int):
    return jsonify({"ok": False, "error": message}), status


def _start(site):
    """Start a manual scan (caller checked scan.start); returns (job, None) or (None, (message, status, retry))."""
    try:
        job = start_website_scan(_jobs(), site, trigger="manual", client=request.remote_addr or "unknown",
                                 actor_id=current_user().id)      # the queue audits it in the same transaction
        return job, None
    except ServerBusyError as exc:
        return None, (str(exc), 503, exc.retry_after)
    except JobLimitError as exc:
        msg = str(exc)
        if "already running in this session" in msg:
            msg = "A scan of this website is already running."
        return None, (msg, 429, None)
    except UnsafeURLError as exc:
        return None, (str(exc), 400, None)
    except LookupError:                                       # the website was deleted meanwhile
        return None, ("Website not found.", 404, None)
    except DatabaseError:
        return None, ("Scan history is temporarily unavailable. Please try again shortly.", 503, None)


# ---- HTML -------------------------------------------------------------------------------------
@bp.get("/websites")
@login_required
def list_page():
    user = current_user()
    sites = _svc().list_for(user.id)
    latest = _svc().latest_scans(user.id)
    from webcheck.policy import allows
    from webcheck.projects import project_public
    projects = [project_public(p, r) for p, r in current_app.extensions["webcheck_projects"].list_for(user.id)
                if allows(r, "website.create")]
    names = {p["id"]: p["name"] for p in projects}
    return render_template("websites/list.html", sites=sites, latest=latest, projects=projects,
                           project_names=names, selected_project=request.args.get("project"))


@bp.post("/websites")
@login_required
def create_page():
    check_csrf()
    try:
        site = _svc().create(current_user().id, request.form.get("name"), request.form.get("url"),
                             project_id=request.form.get("project_id") or None)
    except WebsiteError as exc:
        flash(str(exc), "error")
        return redirect(url_for("websites.list_page"))
    except LookupError:
        abort(404)
    flash(f"Added {site.name}.", "success")
    return redirect(url_for("websites.detail_page", website_id=site.id))


@bp.get("/websites/<website_id>")
@login_required
def detail_page(website_id):
    site = _site_or_404(website_id)
    uid = current_user().id
    scans = _svc().scans(uid, site.id)
    health = health_payload(uid, site)
    return render_template("websites/detail.html", site=site, scans=scans, health=health,
                           **testing_context(uid, site, health))


def testing_context(uid, site, health) -> dict:
    """Phase 5–9 panels: the test profile, the latest scan's coverage, findings with reviews, evidence."""
    from scanner import catalogue
    from webcheck.policy import allows
    found = _svc().get_with_role(uid, site.id)
    role = found[1] if found else None
    latest = _history().latest_completed(uid, site.id)
    result = latest.result if latest is not None and latest.result else None
    reviews = _reviews().list(uid, site.id)
    findings = []
    if result:
        from webcheck.store import fingerprint
        for f in result.get("findings", []):
            fp = fingerprint(f)
            findings.append({**f, "fingerprint": fp, "review": reviews.get(fp)})
    evidence = current_app.extensions["webcheck_evidence"].list(latest.id, uid) if latest else []
    credentials = []
    if allows(role, "credential.view"):
        try:
            credentials = current_app.extensions["webcheck_credentials"].list(uid, site.project_id)
        except Exception:                                    # noqa: BLE001 - vault not configured: none listed
            credentials = []
    settings = current_app.config["WEBCHECK_SETTINGS"]
    from webcheck.reviews import LABELS, annotate
    annotate(health.get("changes"), reviews)
    return {"role": role, "can_profile": allows(role, "website.test_profile"),
            "can_review": allows(role, "finding.review"), "latest": latest, "result": result,
            "coverage": (result.get("coverage") or catalogue.coverage(result.get("checks", []))) if result else [],
            "findings": findings, "evidence": evidence or [], "credentials": credentials,
            "profile": dict(site.test_profile or {}), "browser_mode": settings.browser_testing,
            "review_labels": LABELS}


def _reviews():
    from webcheck.reviews import ReviewService
    return ReviewService(_svc().db, _svc(), _svc().audit)


@bp.get("/api/websites/<website_id>/reviews")
@login_required
def api_reviews(website_id):
    try:
        return jsonify({"ok": True, "reviews": _reviews().list(current_user().id, website_id)})
    except LookupError:
        return _api_error("Website not found.", 404)


@bp.put("/api/websites/<website_id>/reviews/<fingerprint>")
@login_required
def api_set_review(website_id, fingerprint):
    from webcheck.reviews import ReviewError
    data = request.get_json(silent=True) or {}
    try:
        review = _reviews().set(current_user().id, website_id, fingerprint, data.get("status"), data.get("note", ""))
    except LookupError:
        return _api_error("Website not found.", 404)
    except ReviewError as exc:
        return _api_error(str(exc), 400)
    return jsonify({"ok": True, "review": review})


@bp.post("/websites/<website_id>/reviews/<fingerprint>")
@login_required
def review_page(website_id, fingerprint):
    from webcheck.reviews import ReviewError
    check_csrf()
    try:
        _reviews().set(current_user().id, website_id, fingerprint, request.form.get("status"),
                       request.form.get("note", ""))
        flash("Review saved.", "success")
    except LookupError:
        abort(404)
    except ReviewError as exc:
        flash(str(exc), "error")
    return redirect(url_for("websites.detail_page", website_id=website_id) + "#findingsPanel")


@bp.post("/websites/<website_id>/edit")
@login_required
def edit_page(website_id):
    check_csrf()
    site = _site_or_404(website_id, "website.update")
    try:
        _svc().update(current_user().id, site.id, name=request.form.get("name"), url=request.form.get("url"))
        flash("Saved.", "success")
    except WebsiteError as exc:
        flash(str(exc), "error")
    return redirect(url_for("websites.detail_page", website_id=site.id))


@bp.post("/websites/<website_id>/monitoring")
@login_required
def monitoring_page(website_id):
    check_csrf()
    site = _site_or_404(website_id, "website.monitoring")
    try:
        _svc().set_monitoring(current_user().id, site.id, request.form.get("enabled") == "1",
                              request.form.get("frequency") or None)
        flash("Monitoring updated.", "success")
    except WebsiteError as exc:
        flash(str(exc), "error")
    return redirect(url_for("websites.detail_page", website_id=site.id))


@bp.post("/websites/<website_id>/delete")
@login_required
def delete_page(website_id):
    check_csrf()
    site = _site_or_404(website_id, "website.delete")
    _svc().delete(current_user().id, site.id)
    flash(f"Deleted {site.name} and its scan history.", "success")
    return redirect(url_for("websites.list_page"))


@bp.post("/websites/<website_id>/scan")
@login_required
def scan_page(website_id):
    check_csrf()
    site = _site_or_404(website_id, "scan.start")
    job, err = _start(site)
    if err:
        flash(err[0], "error")
        return redirect(url_for("websites.detail_page", website_id=site.id))
    return redirect(url_for("dashboard", scan=job.id))      # live progress in the scanner view


# ---- JSON API ----------------------------------------------------------------------------------
@bp.get("/api/websites")
@login_required
def api_list():
    user = current_user()
    latest = _svc().latest_scans(user.id)
    sites = _svc().list_for(user.id, project_id=request.args.get("project_id") or None)
    return jsonify({"ok": True, "websites": [website_public(s, latest.get(s.id)) for s in sites]})


@bp.post("/api/websites")
@login_required
def api_create():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return _api_error("Send a JSON body with 'url' and optionally 'name'.", 400)
    project_id = data.get("project_id")
    if project_id is not None and not isinstance(project_id, str):
        return _api_error("'project_id' must be a string.", 400)
    try:
        site = _svc().create(current_user().id, data.get("name"), data.get("url"), project_id=project_id)
    except WebsiteError as exc:
        return _api_error(str(exc), 400)
    except LookupError:
        return _api_error("Project not found.", 404)
    return jsonify({"ok": True, "website": website_public(site)}), 201


@bp.get("/api/websites/<website_id>")
@login_required
def api_get(website_id):
    site = _svc().get(current_user().id, website_id)
    if site is None:
        return _api_error("Website not found.", 404)
    scans = _svc().scans(current_user().id, site.id, limit=1)
    return jsonify({"ok": True, "website": website_public(site, scans[0] if scans else None)})


@bp.patch("/api/websites/<website_id>")
@login_required
def api_update(website_id):
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return _api_error("Send a JSON body with 'name' and/or 'url'.", 400)
    monitoring = data.get("monitoring")
    if monitoring is not None and not isinstance(monitoring, dict):
        return _api_error("'monitoring' must be an object with 'enabled' and optionally 'frequency'.", 400)
    try:
        site = _svc().authorize(current_user().id, website_id, "website.view")
        if "name" in data or "url" in data:
            site = _svc().update(current_user().id, website_id, name=data.get("name"), url=data.get("url"))
        if monitoring is not None:
            site = _svc().set_monitoring(current_user().id, website_id, monitoring.get("enabled"),
                                         monitoring.get("frequency"))
    except LookupError:
        return _api_error("Website not found.", 404)
    except WebsiteError as exc:
        return _api_error(str(exc), 400)
    return jsonify({"ok": True, "website": website_public(site)})


@bp.delete("/api/websites/<website_id>")
@login_required
def api_delete(website_id):
    _site_or_404(website_id, "website.delete")              # 404 if not visible, 403 if the role is too low
    if not _svc().delete(current_user().id, website_id):
        return _api_error("Website not found.", 404)
    return jsonify({"ok": True})


@bp.post("/api/websites/<website_id>/scan")
@login_required
def api_scan(website_id):
    try:
        site = _svc().authorize(current_user().id, website_id, "scan.start")
    except LookupError:
        return _api_error("Website not found.", 404)
    job, err = _start(site)
    if err:
        resp, status = _api_error(err[0], err[1])
        if err[2]:
            resp.headers["Retry-After"] = str(err[2])
        return resp, status
    return jsonify({"ok": True, "scan": job.public(include_result=False)}), 202


def _history():
    return current_app.extensions["webcheck_history"]


def recommendations_for(latest, changes) -> list[dict]:
    from webcheck.recommendations import recommendations
    if latest is None or latest.result is None:
        return []
    new = {i["fingerprint"] for i in (changes or {}).get("new", [])} if changes and changes.get("previous_scan_id") \
        else set()
    return recommendations(latest.result, new_fingerprints=new, fingerprints=_history().fingerprints(latest.id))


def health_payload(user_id, site) -> dict:
    latest = _history().latest_completed(user_id, site.id)
    changes = _history().changes(user_id, latest.id) if latest else None
    return {
        "website_id": str(site.id),
        "latest_scan_id": latest.id if latest else None,
        "health": latest.score_breakdown if latest else None,
        "availability": latest.availability_state if latest else None,
        "changes": changes,
        "trend": _history().trend(user_id, site.id),
        "recommendations": recommendations_for(latest, changes),
    }


def _profiles():
    from webcheck.test_profiles import TestProfileService
    return TestProfileService(_svc().db, _svc(), _svc().audit)


@bp.get("/api/websites/<website_id>/test-profile")
@login_required
def api_test_profile(website_id):
    try:
        return jsonify({"ok": True, "profile": _profiles().get(current_user().id, website_id)})
    except LookupError:
        return _api_error("Website not found.", 404)


@bp.put("/api/websites/<website_id>/test-profile")
@login_required
def api_set_test_profile(website_id):
    from webcheck.test_profiles import ProfileError
    try:
        profile = _profiles().set(current_user().id, website_id, request.get_json(silent=True))
    except LookupError:
        return _api_error("Website not found.", 404)
    except ProfileError as exc:
        return _api_error(str(exc), 400)
    return jsonify({"ok": True, "profile": profile})


@bp.post("/websites/<website_id>/test-profile")
@login_required
def test_profile_page(website_id):
    from webcheck.test_profiles import ProfileError
    check_csrf()
    f = request.form
    data = {"browser": f.get("browser") == "on", "security_probes": f.get("security_probes") == "on",
            "allow_unsafe_api": f.get("allow_unsafe_api") == "on", "confirm_unsafe": f.get("confirm_unsafe") == "on",
            "restricted_paths": [p.strip() for p in (f.get("restricted_paths") or "").splitlines() if p.strip()]}
    for key in ("credential_id", "login_url", "api_spec_url"):
        if (f.get(key) or "").strip():
            data[key] = f.get(key).strip()
    try:
        _profiles().set(current_user().id, website_id, data)
        flash("Test profile saved.", "success")
    except LookupError:
        abort(404)
    except ProfileError as exc:
        flash(str(exc), "error")
    return redirect(url_for("websites.detail_page", website_id=website_id))


@bp.get("/api/websites/<website_id>/health")
@login_required
def api_health(website_id):
    site = _svc().get(current_user().id, website_id)
    if site is None:
        return _api_error("Website not found.", 404)
    return jsonify({"ok": True, **health_payload(current_user().id, site)})


@bp.get("/api/websites/<website_id>/recommendations")
@login_required
def api_recommendations(website_id):
    site = _svc().get(current_user().id, website_id)
    if site is None:
        return _api_error("Website not found.", 404)
    payload = health_payload(current_user().id, site)
    return jsonify({"ok": True, "scan_id": payload["latest_scan_id"], "recommendations": payload["recommendations"]})


@bp.get("/api/websites/<website_id>/scans/<scan_id>/changes")
@login_required
def api_changes(website_id, scan_id):
    site = _svc().get(current_user().id, website_id)
    changes = _history().changes(current_user().id, scan_id, website_id=site.id) if site else None
    if changes is None or site is None:
        return _api_error("Completed scan not found for this website.", 404)
    return jsonify({"ok": True, "changes": changes})


@bp.get("/api/websites/<website_id>/scans")
@login_required
def api_scans(website_id):
    site = _svc().get(current_user().id, website_id)
    if site is None:
        return _api_error("Website not found.", 404)
    limit = min(max(request.args.get("limit", 20, type=int) or 20, 1), 100)
    rows = _svc().scans(current_user().id, site.id, limit=limit)
    return jsonify({"ok": True, "scans": [scan_public(r, include_result=False) for r in rows]})
