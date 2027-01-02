"""Projects, members and audit JSON API (P0, findings F-01 and F-03). Sign-in required everywhere.

Non-members get 404 (existence is not revealed); members whose role is too low get 403.
"""
from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from webcheck.audit import audit_public
from webcheck.egress import TargetError, target_public
from webcheck.auth import current_user, login_required
from webcheck.policy import Forbidden, allows, platform_allows
from webcheck.projects import ProjectError, project_public

bp = Blueprint("projects", __name__)


def _svc():
    return current_app.extensions["webcheck_projects"]


def _audit():
    return current_app.extensions["webcheck_audit"]


def _err(message: str, status: int):
    return jsonify({"ok": False, "error": message}), status


def _json() -> dict | None:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


@bp.get("/api/projects")
@login_required
def api_list():
    return jsonify({"ok": True, "projects": [project_public(p, r) for p, r in _svc().list_for(current_user().id)]})


@bp.post("/api/projects")
@login_required
def api_create():
    data = _json()
    if data is None:
        return _err("Send a JSON body with 'name'.", 400)
    try:
        project = _svc().create(current_user().id, data.get("name"))
    except ProjectError as exc:
        return _err(str(exc), 400)
    return jsonify({"ok": True, "project": project_public(project, "owner")}), 201


@bp.get("/api/projects/<project_id>")
@login_required
def api_get(project_id):
    found = _svc().get(current_user().id, project_id)
    if found is None:
        return _err("Project not found.", 404)
    return jsonify({"ok": True, "project": project_public(*found)})


@bp.patch("/api/projects/<project_id>")
@login_required
def api_rename(project_id):
    data = _json()
    if data is None:
        return _err("Send a JSON body with 'name'.", 400)
    try:
        project = _svc().rename(current_user().id, project_id, data.get("name"))
    except LookupError:
        return _err("Project not found.", 404)
    except ProjectError as exc:
        return _err(str(exc), 400)
    return jsonify({"ok": True, "project": project_public(project, _svc().role(current_user().id, project.id))})


@bp.get("/api/projects/<project_id>/members")
@login_required
def api_members(project_id):
    try:
        return jsonify({"ok": True, "members": _svc().members(current_user().id, project_id)})
    except LookupError:
        return _err("Project not found.", 404)


@bp.post("/api/projects/<project_id>/members")
@login_required
def api_add_member(project_id):
    data = _json()
    if data is None:
        return _err("Send a JSON body with 'email' and 'role'.", 400)
    # SEC-04: adding a member creates an invitation, with the same answer whether or not the address has an
    # account; the person joins when they accept it (webcheck/identity.py)
    try:
        inv = current_app.extensions["webcheck_identity"].invite(current_user().id, project_id, data.get("email"),
                                                                 data.get("role"))
    except LookupError:
        return _err("Project not found.", 404)
    except ProjectError as exc:
        return _err(str(exc), 400)
    notice = (f"Invitation e-mailed to {inv['email']}." if inv["sent"] else
              f"Invitation created for {inv['email']}. E-mail is not set up here, so send them this link yourself "
              f"(it is shown only now, valid {inv['expires_in_days']} days): {inv['link']}")
    return jsonify({"ok": True, "invitation": inv, "notice": notice}), 202


@bp.get("/api/projects/<project_id>/invitations")
@login_required
def api_invitations(project_id):
    try:
        return jsonify({"ok": True, "invitations": current_app.extensions["webcheck_identity"].invitations(
            current_user().id, project_id)})
    except LookupError:
        return _err("Project not found.", 404)


@bp.delete("/api/projects/<project_id>/invitations/<invitation_id>")
@login_required
def api_revoke_invitation(project_id, invitation_id):
    try:
        ok = current_app.extensions["webcheck_identity"].revoke_invitation(current_user().id, project_id,
                                                                          invitation_id)
    except LookupError:
        return _err("Project not found.", 404)
    return jsonify({"ok": True}) if ok else _err("Invitation not found.", 404)


@bp.patch("/api/projects/<project_id>/members/<member_id>")
@login_required
def api_change_role(project_id, member_id):
    data = _json()
    if data is None:
        return _err("Send a JSON body with 'role'.", 400)
    try:
        member = _svc().change_role(current_user().id, project_id, member_id, data.get("role"))
    except LookupError:
        return _err("Member not found.", 404)
    except ProjectError as exc:
        return _err(str(exc), 400)
    return jsonify({"ok": True, "member": member})


@bp.delete("/api/projects/<project_id>/members/<member_id>")
@login_required
def api_remove_member(project_id, member_id):
    try:
        _svc().remove_member(current_user().id, project_id, member_id)
    except LookupError:
        return _err("Member not found.", 404)
    except ProjectError as exc:
        return _err(str(exc), 400)
    return jsonify({"ok": True})


def _page_args():
    limit = min(max(request.args.get("limit", 100, type=int) or 100, 1), 500)
    before = request.args.get("before", type=int)
    return limit, before


@bp.get("/api/projects/<project_id>/audit")
@login_required
def api_project_audit(project_id):
    found = _svc().get(current_user().id, project_id)
    if found is None:
        return _err("Project not found.", 404)
    if not allows(found[1], "audit.view"):
        raise Forbidden()
    limit, before = _page_args()
    events = _audit().list(project_id=found[0].id, limit=limit, before_id=before)
    return jsonify({"ok": True, "events": [audit_public(e) for e in events]})


@bp.get("/api/admin/audit")
@login_required
def api_admin_audit():
    if not platform_allows(current_user(), "audit.view_all"):
        raise Forbidden("Only platform administrators can see the full audit log.")
    limit, before = _page_args()
    events = _audit().list(limit=limit, before_id=before)
    return jsonify({"ok": True, "events": [audit_public(e) for e in events]})


# ---- internal targets (F-05) ------------------------------------------------------------------
def _targets():
    return current_app.extensions["webcheck_targets"]


@bp.get("/api/projects/<project_id>/targets")
@login_required
def api_targets(project_id):
    try:
        rows = _targets().for_project(current_user().id, project_id)
    except LookupError:
        return _err("Project not found.", 404)
    return jsonify({"ok": True, "targets": [target_public(t) for t in rows]})


@bp.post("/api/projects/<project_id>/targets")
@login_required
def api_request_target(project_id):
    data = _json()
    if data is None:
        return _err("Send a JSON body with 'hostname', 'networks', 'ports', 'reason' and 'days'.", 400)
    try:
        t = _targets().request(current_user().id, project_id, data.get("hostname"), data.get("networks"),
                               data.get("ports"), data.get("reason"), data.get("days"))
    except LookupError:
        return _err("Project not found.", 404)
    except TargetError as exc:
        return _err(str(exc), 400)
    return jsonify({"ok": True, "target": target_public(t)}), 201


@bp.get("/api/admin/targets")
@login_required
def api_admin_targets():
    status = request.args.get("status") or None
    rows = _targets().list_all(current_user(), status)
    return jsonify({"ok": True, "targets": [target_public(t) for t in rows]})


def _decide(target_id, approve: bool):
    data = request.get_json(silent=True) or {}
    try:
        t = _targets().decide(current_user(), target_id, approve, data.get("note", "") if isinstance(data, dict) else "")
    except LookupError:
        return _err("Target not found.", 404)
    except TargetError as exc:
        return _err(str(exc), 409)
    return jsonify({"ok": True, "target": target_public(t)})


@bp.post("/api/admin/targets/<target_id>/approve")
@login_required
def api_approve_target(target_id):
    return _decide(target_id, True)


@bp.post("/api/admin/targets/<target_id>/reject")
@login_required
def api_reject_target(target_id):
    return _decide(target_id, False)


@bp.post("/api/targets/<target_id>/revoke")
@login_required
def api_revoke_target(target_id):
    try:
        t = _targets().revoke(current_user(), target_id)
    except LookupError:
        return _err("Target not found.", 404)
    except TargetError as exc:
        return _err(str(exc), 409)
    return jsonify({"ok": True, "target": target_public(t)})


# ---- the target owner's authorisation for browser testing (production readiness, migration 0025) -----------
def _bauth():
    return current_app.extensions["webcheck_browser_auth"]


@bp.get("/api/projects/<project_id>/browser-authorizations")
@login_required
def api_browser_auths(project_id):
    from webcheck.browser_authorizations import authorization_public
    try:
        rows = _bauth().for_project(current_user().id, project_id)
    except LookupError:
        return _err("Project not found.", 404)
    return jsonify({"ok": True, "authorizations": [authorization_public(r) for r in rows]})


@bp.post("/api/projects/<project_id>/browser-authorizations")
@login_required
def api_request_browser_auth(project_id):
    from webcheck.browser_authorizations import authorization_public
    data = _json()
    if data is None:
        return _err("Send a JSON body with 'website_id', 'scope', 'owner_name', 'owner_contact', 'evidence_ref', "
                    "'reason' and 'days'.", 400)
    try:
        r = _bauth().request(current_user().id, project_id, data.get("website_id"), data.get("scope"),
                             data.get("third_party", "block"), data.get("intrusive_allowed") is True,
                             data.get("owner_name"), data.get("owner_contact"), data.get("evidence_ref"),
                             data.get("reason"), data.get("days"))
    except LookupError:
        return _err("Project or website not found.", 404)
    except TargetError as exc:
        return _err(str(exc), 400)
    return jsonify({"ok": True, "authorization": authorization_public(r)}), 201


@bp.get("/api/admin/browser-authorizations")
@login_required
def api_admin_browser_auths():
    from webcheck.browser_authorizations import authorization_public
    rows = _bauth().list_all(current_user(), request.args.get("status") or None)
    return jsonify({"ok": True, "authorizations": [authorization_public(r) for r in rows]})


def _decide_bauth(auth_id, approve: bool):
    from webcheck.browser_authorizations import authorization_public
    data = request.get_json(silent=True) or {}
    try:
        r = _bauth().decide(current_user(), auth_id, approve, data.get("note", "") if isinstance(data, dict) else "")
    except LookupError:
        return _err("Authorisation not found.", 404)
    except TargetError as exc:
        return _err(str(exc), 409)
    return jsonify({"ok": True, "authorization": authorization_public(r)})


@bp.post("/api/admin/browser-authorizations/<auth_id>/approve")
@login_required
def api_approve_browser_auth(auth_id):
    return _decide_bauth(auth_id, True)


@bp.post("/api/admin/browser-authorizations/<auth_id>/reject")
@login_required
def api_reject_browser_auth(auth_id):
    return _decide_bauth(auth_id, False)


@bp.post("/api/browser-authorizations/<auth_id>/revoke")
@login_required
def api_revoke_browser_auth(auth_id):
    from webcheck.browser_authorizations import authorization_public
    try:
        r = _bauth().revoke(current_user(), auth_id)
    except LookupError:
        return _err("Authorisation not found.", 404)
    except TargetError as exc:
        return _err(str(exc), 409)
    return jsonify({"ok": True, "authorization": authorization_public(r)})
