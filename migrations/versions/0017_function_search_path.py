"""Pin every WebCheck function's search_path (independent review of P1, finding P1-R01).

PostgreSQL searches a session's temporary schema before pg_catalog and public for table names.
The trigger and SECURITY DEFINER functions resolved their table names at run time, so a role
with TEMP (by default every role) could create a temporary ``pg_class``,
``project_membership_events``, ``project_members`` or ``webcheck_system_roles`` and make them
read or write that instead: backdate audit events (N-04), make membership changes that are never
recorded (N-10), widen row-level security, or pass as a system role.

Each function now runs with ``search_path = pg_catalog, public, pg_temp`` (temporary schema
last, as PostgreSQL's documentation recommends for SECURITY DEFINER functions). ``grant-app-role``
also revokes TEMPORARY on the database from PUBLIC (webcheck/db_roles.py), and verify-db checks
both.

Revision ID: 0017
Revises: 0016
"""
from __future__ import annotations

from alembic import op

revision = '0017'
down_revision = '0016'
branch_labels = None
depends_on = None

SAFE_PATH = "pg_catalog, public, pg_temp"
FUNCTIONS = {                       # signature -> search_path before this revision (None = unset)
    "audit_events_append_only()": None,
    "audit_events_server_fields()": None,
    "project_membership_events_append_only()": None,
    "project_membership_record()": "public",
    "webcheck_uid()": None,
    "webcheck_is_system()": None,
    "webcheck_is_platform_admin()": None,
    "webcheck_member_projects()": "public",
    "webcheck_project_is_empty(uuid)": "public",
    "webcheck_scan_counts(text, uuid)": "public",
}


def upgrade() -> None:
    for sig in FUNCTIONS:
        op.execute(f"ALTER FUNCTION {sig} SET search_path = {SAFE_PATH}")


def downgrade() -> None:
    # Nothing is deleted; this only restores the earlier (unsafe) settings.
    for sig, before in FUNCTIONS.items():
        op.execute(f"ALTER FUNCTION {sig} SET search_path = {before}" if before
                   else f"ALTER FUNCTION {sig} RESET search_path")
