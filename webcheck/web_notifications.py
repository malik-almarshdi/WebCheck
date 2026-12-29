"""Notification pages and API (M1.7). Signed-in users only; each sees only their own."""
from __future__ import annotations

from flask import Blueprint, abort, current_app, jsonify, redirect, render_template, request, url_for

from webcheck.auth import check_csrf, current_user, login_required
from webcheck.notifications import notification_public

bp = Blueprint("notifications", __name__)


def _svc():
    return current_app.extensions["webcheck_notifications"]


@bp.app_context_processor
def inject_unread():
    user = current_user()
    if user is None:
        return {}
    try:
        return {"unread_notifications": _svc().unread_count(user.id)}
    except Exception:                         # the bell must never break a page
        return {"unread_notifications": 0}


@bp.get("/notifications")
@login_required
def page():
    items = _svc().list_for(current_user().id, limit=100)
    return render_template("notifications.html", items=items)


@bp.post("/notifications/<nid>/read")
@login_required
def read_page(nid):
    check_csrf()
    if not _svc().mark_read(current_user().id, nid):        # not theirs (or no such alert): same as the API
        abort(404)
    return redirect(url_for("notifications.page"))


@bp.post("/notifications/read-all")
@login_required
def read_all_page():
    check_csrf()
    _svc().mark_all_read(current_user().id)
    return redirect(url_for("notifications.page"))


@bp.get("/api/notifications")
@login_required
def api_list():
    unread_only = request.args.get("unread") == "1"
    limit = min(max(request.args.get("limit", 50, type=int) or 50, 1), 200)
    items = _svc().list_for(current_user().id, limit=limit, unread_only=unread_only)
    return jsonify({"ok": True, "unread": _svc().unread_count(current_user().id),
                    "notifications": [notification_public(n) for n in items]})


@bp.post("/api/notifications/<nid>/read")
@login_required
def api_read(nid):
    if not _svc().mark_read(current_user().id, nid):
        return jsonify({"ok": False, "error": "Notification not found."}), 404
    return jsonify({"ok": True})


@bp.post("/api/notifications/read-all")
@login_required
def api_read_all():
    return jsonify({"ok": True, "marked": _svc().mark_all_read(current_user().id)})
