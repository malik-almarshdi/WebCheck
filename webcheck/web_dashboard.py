"""Signed-in dashboard page and API (M1.8)."""
from __future__ import annotations

from flask import Blueprint, current_app, jsonify, render_template

from webcheck.auth import current_user, login_required

bp = Blueprint("overview", __name__)


def _data():
    return current_app.extensions["webcheck_dashboard"].build(current_user().id)


@bp.get("/overview")
@login_required
def page():
    return render_template("overview.html", d=_data())


@bp.get("/api/dashboard")
@login_required
def api():
    return jsonify({"ok": True, **_data()})
