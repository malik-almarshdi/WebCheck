"""Review R-06: only the audit table's owner may purge it; nobody may rewrite it.

Before: DELETE/TRUNCATE were allowed when the session set webcheck.audit_purge = 'on',
a setting any connection (including the application's) could set. Now the trigger
allows DELETE and TRUNCATE only for the role that owns audit_events (the migration
role) and refuses UPDATE always. The application must connect as a separate role
that has only INSERT and SELECT on audit_events (python -m webcheck grant-app-role);
production refuses to start otherwise.

Revision ID: 0013
Revises: 0012
Create Date: 2026-12-29
"""
from alembic import op


revision = '0013'
down_revision = '0012'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE OR REPLACE FUNCTION audit_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            table_owner name;
        BEGIN
            IF TG_OP <> 'UPDATE' THEN
                SELECT pg_get_userbyid(c.relowner) INTO table_owner FROM pg_class c WHERE c.oid = TG_RELID;
                IF current_user = table_owner THEN
                    RETURN OLD;                 -- retention purges by the owning (migration) role only
                END IF;
            END IF;
            RAISE EXCEPTION 'audit_events is append-only (% refused for role %)', TG_OP, current_user
                USING ERRCODE = 'insufficient_privilege';
        END $$;
    """)


def downgrade() -> None:
    op.execute("""
        CREATE OR REPLACE FUNCTION audit_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP <> 'UPDATE' AND coalesce(current_setting('webcheck.audit_purge', true), '') = 'on' THEN
                RETURN OLD;
            END IF;
            RAISE EXCEPTION 'audit_events is append-only (% refused)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END $$;
    """)
