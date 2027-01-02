"""Project and administration pages (read-only views; every change goes through the tested JSON API).

The pages render what the signed-in user may see, section by section, with the same services and permission
checks as the API: a section the role cannot see is left out, never shown empty or faked. Buttons call the
JSON endpoints from ``static/js/manage.js`` (same origin, JSON body: the app's Origin check applies).
"""
from __future__ import annotations

from flask import Blueprint, abort, current_app, render_template

from webcheck.auth import current_user, login_required
from webcheck.policy import Forbidden, allows, platform_allows

bp = Blueprint("pages", __name__)

ROLE_ORDER = ("viewer", "tester", "admin", "owner")


def _ext(name):
    return current_app.extensions[name]


def _section(fn, default=None):
    """A section the role may not see (or an unconfigured vault) is left out; other errors fail the page (UI-07)."""
    from webcheck.vault import VaultUnavailable
    try:
        return fn()
    except (Forbidden, LookupError, VaultUnavailable):
        return default


@bp.get("/projects")
@login_required
def projects_page():
    from webcheck.projects import project_public
    uid = current_user().id
    projects = [project_public(p, r) for p, r in _ext("webcheck_projects").list_for(uid)]
    sites = _ext("webcheck_websites").list_for(uid)
    counts: dict[str, int] = {}
    for s in sites:
        counts[str(s.project_id)] = counts.get(str(s.project_id), 0) + 1
    return render_template("projects/list.html", projects=projects, counts=counts)


@bp.get("/projects/<project_id>")
@login_required
def project_page(project_id):
    from webcheck.audit import audit_public
    from webcheck.browser_authorizations import authorization_public
    from webcheck.egress import target_public
    from webcheck.projects import project_public
    from webcheck.vault import KINDS
    uid = current_user().id
    found = _ext("webcheck_projects").get(uid, project_id)
    if found is None:
        abort(404)
    project, role = found
    pid = project.id
    websites = _ext("webcheck_websites").list_for(uid, project_id=pid)
    ctx = {
        "project": project_public(project, role), "role": role, "websites": websites,
        "can": {a: allows(role, a) for a in ("project.rename", "project.members.manage", "credential.manage",
                                             "environment.manage", "project.retention", "target.request",
                                             "audit.view", "website.create", "credential.view",
                                             "browser_auth.request", "browser_auth.view")},
        "roles": ROLE_ORDER, "credential_kinds": KINDS,
        "members": _section(lambda: _ext("webcheck_projects").members(uid, pid), []),
        "invitations": _section(lambda: _ext("webcheck_identity").invitations(uid, pid), [])
        if allows(role, "project.members.manage") else [],
        "credentials": _section(lambda: _ext("webcheck_credentials").list(uid, pid)) if allows(role, "credential.view")
        else None,
        "environments": _section(lambda: _ext("webcheck_environments").list(uid, pid), []),
        "retention_days": _section(lambda: _ext("webcheck_environments").retention(uid, pid)),
        "targets": _section(lambda: [target_public(t) for t in _ext("webcheck_targets").for_project(uid, pid)], []),
        "browser_auths": _section(lambda: [authorization_public(r) for r in
                                           _ext("webcheck_browser_auth").for_project(uid, pid)], [])
        if allows(role, "browser_auth.view") else [],
        "browser_mode": current_app.config["WEBCHECK_SETTINGS"].browser_testing
        if "WEBCHECK_SETTINGS" in current_app.config else None,
        "audit": [audit_public(e) for e in _ext("webcheck_audit").list(project_id=pid, limit=50)]
        if allows(role, "audit.view") else None,
        "vault_ready": _section(lambda: bool(_ext("webcheck_credentials")._keys()), False),
    }
    return render_template("projects/detail.html", **ctx)


@bp.get("/admin")
@login_required
def admin_page():
    from webcheck.audit import audit_public
    from webcheck.egress import target_public
    user = current_user()
    if not platform_allows(user, "audit.view_all"):
        raise Forbidden("Only platform administrators can open the administration page.")
    users = _ext("webcheck_users").list(user, "", 200, 0)
    targets = [target_public(t) for t in _ext("webcheck_targets").list_all(user, None)]
    from webcheck.browser_authorizations import authorization_public
    browser_auths = [authorization_public(r) for r in _ext("webcheck_browser_auth").list_all(user, None)]
    audit = [audit_public(e) for e in _ext("webcheck_audit").list(limit=100)]
    return render_template("admin.html", users=users, targets=targets, browser_auths=browser_auths, audit=audit)
