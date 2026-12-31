"""Phase 2 JSON API: environments, retention, evidence and account administration. Sign-in required.

Non-members get 404 (existence is not revealed); members whose role is too low get 403; account
administration needs a platform administrator. Every check is made on the server.
"""
from __future__ import annotations

from flask import Blueprint, Response, current_app, jsonify, request

from webcheck.auth import current_user, login_required
from webcheck.environments import MISSING, EnvironmentError_
from webcheck.evidence import RESTRICTED, evidence_public
from webcheck.users import UserAdminError

bp = Blueprint("platform", __name__)


def _env():
    return current_app.extensions["webcheck_environments"]


def _err(message: str, status: int):
    return jsonify({"ok": False, "error": message}), status


def _json() -> dict | None:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def _client() -> str:
    return request.remote_addr or "unknown"


# ---- environments ----------------------------------------------------------------------------------------
@bp.get("/api/projects/<project_id>/environments")
@login_required
def api_environments(project_id):
    try:
        return jsonify({"ok": True, "environments": _env().list(current_user().id, project_id)})
    except LookupError:
        return _err("Project not found.", 404)


@bp.post("/api/projects/<project_id>/environments")
@login_required
def api_create_environment(project_id):
    data = _json()
    if data is None:
        return _err("Send a JSON body with 'name', and optionally 'kind' and 'description'.", 400)
    try:
        env = _env().create(current_user().id, project_id, data.get("name"), data.get("kind"), data.get("description"))
    except LookupError:
        return _err("Project not found.", 404)
    except EnvironmentError_ as exc:
        return _err(str(exc), 400)
    return jsonify({"ok": True, "environment": env}), 201


@bp.patch("/api/projects/<project_id>/environments/<environment_id>")
@login_required
def api_update_environment(project_id, environment_id):
    data = _json()
    if data is None:
        return _err("Send a JSON body with 'name', 'kind' or 'description'.", 400)
    try:
        env = _env().update(current_user().id, project_id, environment_id, data.get("name"), data.get("kind"),
                            data.get("description"))
    except LookupError:
        return _err("Environment not found.", 404)
    except EnvironmentError_ as exc:
        return _err(str(exc), 400)
    return jsonify({"ok": True, "environment": env})


@bp.delete("/api/projects/<project_id>/environments/<environment_id>")
@login_required
def api_delete_environment(project_id, environment_id):
    try:
        _env().delete(current_user().id, project_id, environment_id)
    except LookupError:
        return _err("Environment not found.", 404)
    return jsonify({"ok": True})


@bp.put("/api/projects/<project_id>/websites/<website_id>/environment")
@login_required
def api_assign_environment(project_id, website_id):
    data = _json() or {}
    try:                                             # authorisation first: validation happens in the service
        out = _env().assign(current_user().id, project_id, website_id, data.get("environment_id", MISSING))
    except LookupError:
        return _err("Website or environment not found.", 404)
    except EnvironmentError_ as exc:
        return _err(str(exc), 400)
    return jsonify({"ok": True, **out})


# ---- retention -------------------------------------------------------------------------------------------
@bp.get("/api/projects/<project_id>/retention")
@login_required
def api_retention(project_id):
    try:
        return jsonify({"ok": True, "retention_days": _env().retention(current_user().id, project_id)})
    except LookupError:
        return _err("Project not found.", 404)


@bp.put("/api/projects/<project_id>/retention")
@login_required
def api_set_retention(project_id):
    data = _json()
    if data is None:
        return _err("Send a JSON body with 'retention_days'.", 400)
    try:
        days = _env().set_retention(current_user().id, project_id, data.get("retention_days"))
    except LookupError:
        return _err("Project not found.", 404)
    except EnvironmentError_ as exc:
        return _err(str(exc), 400)
    return jsonify({"ok": True, "retention_days": days})


RESTRICTED_MESSAGE = ("This evidence was captured while signed in with the project's test credential; "
                      "only testers, admins and owners of the project can open it.")


def _audit_download(action, *, outcome="success", project_id=None, target_id=None, details=None):
    audit = current_app.extensions.get("webcheck_audit")
    if audit is not None:
        audit.record_now(action=action, actor_id=current_user().id, outcome=outcome, project_id=project_id,
                         target_type="evidence", target_id=target_id, details=details or {})


# ---- evidence --------------------------------------------------------------------------------------------
@bp.get("/api/scan/<scan_id>/evidence")
@login_required
def api_scan_evidence(scan_id):
    items = current_app.extensions["webcheck_evidence"].list(scan_id, current_user().id)
    if items is None:
        return _err("Scan not found.", 404)
    if items == RESTRICTED:
        return _err(RESTRICTED_MESSAGE, 403)
    return jsonify({"ok": True, "evidence": items})


@bp.get("/api/evidence/<evidence_id>")
@login_required
def api_evidence(evidence_id):
    row = current_app.extensions["webcheck_evidence"].get(evidence_id, current_user().id)
    if row is None:
        return _err("Evidence not found.", 404)
    if row == RESTRICTED:
        return _err(RESTRICTED_MESSAGE, 403)
    return jsonify({"ok": True, "evidence": evidence_public(row)})


@bp.get("/api/evidence/<evidence_id>/download")
@login_required
def api_evidence_download(evidence_id):
    row = current_app.extensions["webcheck_evidence"].get(evidence_id, current_user().id)
    if row is None:
        return _err("Evidence not found.", 404)
    if row == RESTRICTED:
        _audit_download("evidence.download", outcome="denied", target_id=evidence_id, details={"reason": "role"})
        return _err(RESTRICTED_MESSAGE, 403)
    # SEC-10: every download of evidence is in the audit trail (who, which item, which scan)
    _audit_download("evidence.download", project_id=row.project_id, target_id=row.id,
                    details={"scan_id": row.scan_id, "kind": row.kind, "signed_in": row.signed_in,
                             "sha256": row.sha256})
    # Stored HTML (and anything else) must never run in WebCheck's origin: attachment, nosniff, and a
    # CSP that sandboxes the response even if a browser renders it inline.
    inline = row.kind == "screenshot" and request.args.get("inline") == "1"
    ext = {"screenshot": "png", "html": "html.txt", "text": "txt"}.get(row.kind, "json")
    resp = Response(row.data, mimetype="image/png" if row.kind == "screenshot" else
                    ("application/json" if ext == "json" else "text/plain"))
    resp.headers["Content-Disposition"] = (f'{"inline" if inline else "attachment"}; '
                                           f'filename="evidence-{row.id}.{ext}"')
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Content-Security-Policy"] = "default-src 'none'; img-src 'self' data:; sandbox"
    resp.headers["Cache-Control"] = "private, no-store"
    resp.headers["X-Evidence-SHA256"] = row.sha256
    return resp


# ---- account administration (platform administrators) ---------------------------------------------------
def _users():
    return current_app.extensions["webcheck_users"]


@bp.get("/api/admin/users")
@login_required
def api_admin_users():
    out = _users().list(current_user(), request.args.get("q", ""), request.args.get("limit", 100, type=int) or 100,
                        request.args.get("offset", 0, type=int) or 0)
    return jsonify({"ok": True, **out})


@bp.post("/api/admin/users/<user_id>/deactivate")
@login_required
def api_admin_deactivate(user_id):
    try:
        out = _users().set_active(current_user(), user_id, False, client=_client())
    except LookupError:
        return _err("User not found.", 404)
    except UserAdminError as exc:
        return _err(str(exc), 400)
    return jsonify({"ok": True, **out})


@bp.post("/api/admin/users/<user_id>/activate")
@login_required
def api_admin_activate(user_id):
    try:
        out = _users().set_active(current_user(), user_id, True, client=_client())
    except LookupError:
        return _err("User not found.", 404)
    return jsonify({"ok": True, **out})


def _admin_target(user_id):
    """The account for an administrator action (403 for non-administrators, LookupError if none)."""
    from webcheck.models import User
    _users()._require(current_user())
    target = _users()._target(current_user(), user_id)
    if not isinstance(target, User):
        raise LookupError("account not found")
    return target


@bp.post("/api/admin/users/<user_id>/reset-link")
@login_required
def api_admin_reset_link(user_id):
    """A one-time password reset link for an account (decision D-8: works without e-mail). Shown once."""
    try:
        target = _admin_target(user_id)
        link = current_app.extensions["webcheck_identity"].issue_reset(current_user(), target.id)
    except LookupError:
        return _err("User not found.", 404)
    return jsonify({"ok": True, "link": link,
                    "notice": f"One-time reset link for {target.email} (valid 60 minutes, shown only now): {link}"})


@bp.post("/api/admin/users/<user_id>/mfa-reset")
@login_required
def api_admin_mfa_reset(user_id):
    """Turn off the second factor of an account that lost its device; signs it out everywhere. Audited."""
    try:
        target = _admin_target(user_id)
    except LookupError:
        return _err("User not found.", 404)
    current_app.extensions["webcheck_identity"].disable_mfa(target, actor=current_user())
    return jsonify({"ok": True, "notice": f"Two-step sign-in was reset for {target.email}; they set it up again "
                                          "at their next sign-in if it is required."})


@bp.post("/api/admin/users/<user_id>/sign-out")
@login_required
def api_admin_sign_out(user_id):
    """Revoke every session of an account (for example a lost laptop). Audited."""
    try:
        target = _admin_target(user_id)
    except LookupError:
        return _err("User not found.", 404)
    auth = current_app.extensions["webcheck_auth"]
    n = auth.sign_out_everywhere(target.id, reason="admin_sign_out")
    auth._audit_now(actor_id=current_user().id, action="admin.sign_out", target_type="user",
                    target_id=str(target.id), details={"sessions_revoked": n})
    return jsonify({"ok": True, "notice": f"{n} session(s) of {target.email} were signed out."})


@bp.post("/api/admin/users/<user_id>/unlock-signin")
@login_required
def api_admin_unlock(user_id):
    try:
        out = _users().unlock(current_user(), user_id, client=_client())
    except LookupError:
        return _err("User not found.", 404)
    except UserAdminError as exc:
        return _err(str(exc), 409)
    return jsonify({"ok": True, **out})


# ---- credential vault (Phase 4): write-only secrets ---------------------------------------------------
def _creds():
    return current_app.extensions["webcheck_credentials"]


def _vault_call(fn):
    from webcheck.credentials import CredentialError
    from webcheck.vault import VaultUnavailable
    try:
        return fn()
    except LookupError:
        return _err("Not found.", 404)
    except CredentialError as exc:
        return _err(str(exc), 400)
    except VaultUnavailable as exc:
        return _err(str(exc), 503)


@bp.get("/api/projects/<project_id>/credentials")
@login_required
def api_credentials(project_id):
    return _vault_call(lambda: jsonify({"ok": True, "credentials": _creds().list(current_user().id, project_id)}))


@bp.post("/api/projects/<project_id>/credentials")
@login_required
def api_create_credential(project_id):
    data = _json()
    if data is None:
        return _err("Send a JSON body with 'name', 'kind' and 'fields'.", 400)

    def go():
        c = _creds().create(current_user().id, project_id, data.get("name"), data.get("kind"), data.get("fields"))
        return jsonify({"ok": True, "credential": c}), 201
    return _vault_call(go)


@bp.put("/api/projects/<project_id>/credentials/<credential_id>/secret")
@login_required
def api_rotate_credential(project_id, credential_id):
    data = _json()
    if data is None:
        return _err("Send a JSON body with 'fields'.", 400)
    return _vault_call(lambda: jsonify({"ok": True, "credential": _creds().rotate(
        current_user().id, project_id, credential_id, data.get("fields"))}))


@bp.patch("/api/projects/<project_id>/credentials/<credential_id>")
@login_required
def api_rename_credential(project_id, credential_id):
    data = _json()
    if data is None:
        return _err("Send a JSON body with 'name'.", 400)
    return _vault_call(lambda: jsonify({"ok": True, "credential": _creds().rename(
        current_user().id, project_id, credential_id, data.get("name"))}))


@bp.delete("/api/projects/<project_id>/credentials/<credential_id>")
@login_required
def api_delete_credential(project_id, credential_id):
    def go():
        _creds().delete(current_user().id, project_id, credential_id)
        return jsonify({"ok": True})
    return _vault_call(go)
