"""P1 (F-11, N-10): PostgreSQL row-level security for project data, and membership history.

Who sees what is decided twice: by the application's queries (webcheck/policy.py) and, from
this revision, by PostgreSQL for roles that are subject to RLS (the web application's role).
The web app tells the database who the user is at the start of every transaction
(``webcheck.user_id``, ``webcheck.owner_session``, ``webcheck.platform_admin``; see
webcheck/db.py). This catches query bugs (a forgotten filter); it cannot stop a fully
compromised web role, which could set those values itself.

* The table owner (the migration role) bypasses RLS, as PostgreSQL does for owners.
* "System" roles (the scan workers: queue, scheduler, alerts, recovery) are listed in
  ``webcheck_system_roles`` by ``python -m webcheck grant-worker-role`` and see everything.
* Server-wide figures the web role needs (queue cap, health) come from SECURITY DEFINER
  functions that return counts only.

N-10: ``project_membership_events`` records every membership change by trigger. Nobody may
update it, and only the owner role may delete from it, so retention of audit_events no longer
affects the "never a member" approval rule.

Revision ID: 0015
Revises: 0014
Create Date: 2026-12-29
"""
from alembic import op

from webcheck.migration_preflight import preflight_downgrade, step_refusal
import sqlalchemy as sa


revision = '0015'
down_revision = '0014'
branch_labels = None
depends_on = None

RLS_TABLES = ("projects", "project_members", "websites", "scans", "findings", "notifications", "alerted_issues",
              "internal_targets", "project_membership_events")


def upgrade() -> None:
    op.create_table('webcheck_system_roles',
    sa.Column('rolname', sa.String(length=63), nullable=False),
    sa.PrimaryKeyConstraint('rolname')
    )
    op.create_table('project_membership_events',
    sa.Column('id', sa.BigInteger(), autoincrement=True, nullable=False),
    sa.Column('at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('project_id', sa.UUID(), nullable=False),
    sa.Column('user_id', sa.UUID(), nullable=False),
    sa.Column('event', sa.String(length=16), nullable=False),
    sa.Column('role', sa.String(length=16), nullable=True),
    sa.Column('actor_id', sa.UUID(), nullable=True),
    sa.CheckConstraint("event IN ('add', 'role_change', 'remove')", name='ck_project_membership_events_event'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_project_membership_events_project_user', 'project_membership_events',
                    ['project_id', 'user_id'], unique=False)

    op.execute("""
        CREATE FUNCTION webcheck_uid() RETURNS uuid LANGUAGE sql STABLE AS $$
            SELECT NULLIF(current_setting('webcheck.user_id', true), '')::uuid
        $$;
        CREATE FUNCTION webcheck_is_system() RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT EXISTS (SELECT 1 FROM webcheck_system_roles WHERE rolname = current_user)
        $$;
        CREATE FUNCTION webcheck_is_platform_admin() RETURNS boolean LANGUAGE sql STABLE AS $$
            SELECT coalesce(current_setting('webcheck.platform_admin', true), '') = 'on'
        $$;
        -- definer functions (owner, so RLS does not apply inside): no recursion through project_members
        CREATE FUNCTION webcheck_member_projects() RETURNS SETOF uuid LANGUAGE sql STABLE SECURITY DEFINER
            SET search_path = public AS $$
            SELECT project_id FROM project_members WHERE user_id = webcheck_uid()
        $$;
        CREATE FUNCTION webcheck_project_is_empty(p uuid) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
            SET search_path = public AS $$
            SELECT NOT EXISTS (SELECT 1 FROM project_members WHERE project_id = p)
        $$;
        CREATE FUNCTION webcheck_scan_counts(owner_key_in text, website_in uuid,
                                             OUT total bigint, OUT by_owner bigint, OUT by_website bigint,
                                             OUT queued bigint)
            LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
            SELECT count(*),
                   count(*) FILTER (WHERE owner_key = owner_key_in),
                   count(*) FILTER (WHERE website_id = website_in),
                   count(*) FILTER (WHERE status = 'queued')
            FROM scans WHERE status IN ('queued', 'running')
        $$;
        REVOKE ALL ON FUNCTION webcheck_member_projects(), webcheck_project_is_empty(uuid),
                               webcheck_scan_counts(text, uuid) FROM PUBLIC;

        CREATE FUNCTION project_membership_record() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
            SET search_path = public AS $$
        BEGIN
            IF TG_OP = 'INSERT' THEN
                INSERT INTO project_membership_events (project_id, user_id, event, role, actor_id)
                VALUES (NEW.project_id, NEW.user_id, 'add', NEW.role, webcheck_uid());
            ELSIF TG_OP = 'UPDATE' AND NEW.role IS DISTINCT FROM OLD.role THEN
                INSERT INTO project_membership_events (project_id, user_id, event, role, actor_id)
                VALUES (NEW.project_id, NEW.user_id, 'role_change', NEW.role, webcheck_uid());
            ELSIF TG_OP = 'DELETE' THEN
                INSERT INTO project_membership_events (project_id, user_id, event, role, actor_id)
                VALUES (OLD.project_id, OLD.user_id, 'remove', OLD.role, webcheck_uid());
            END IF;
            RETURN NULL;
        END $$;
        CREATE TRIGGER project_members_history AFTER INSERT OR UPDATE OR DELETE ON project_members
            FOR EACH ROW EXECUTE FUNCTION project_membership_record();

        CREATE FUNCTION project_membership_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE table_owner name;
        BEGIN
            IF TG_OP <> 'UPDATE' THEN
                SELECT pg_get_userbyid(c.relowner) INTO table_owner FROM pg_class c WHERE c.oid = TG_RELID;
                IF current_user = table_owner THEN RETURN OLD; END IF;
            END IF;
            RAISE EXCEPTION 'project_membership_events is append-only (% refused for role %)', TG_OP, current_user
                USING ERRCODE = 'insufficient_privilege';
        END $$;
        CREATE TRIGGER project_membership_events_no_update_delete BEFORE UPDATE OR DELETE
            ON project_membership_events FOR EACH ROW EXECUTE FUNCTION project_membership_events_append_only();
        CREATE TRIGGER project_membership_events_no_truncate BEFORE TRUNCATE
            ON project_membership_events FOR EACH STATEMENT EXECUTE FUNCTION project_membership_events_append_only();
    """)
    # backfill: today's members, then the history the audit trail already holds
    op.execute("""
        INSERT INTO project_membership_events (at, project_id, user_id, event, role)
        SELECT added_at, project_id, user_id, 'add', role FROM project_members;
        INSERT INTO project_membership_events (at, project_id, user_id, event, role, actor_id)
        SELECT at, project_id, target_id::uuid,
               CASE action WHEN 'member.add' THEN 'add' WHEN 'member.remove' THEN 'remove' ELSE 'role_change' END,
               details->>'role', actor_id
        FROM audit_events
        WHERE action IN ('member.add', 'member.remove', 'member.role_change') AND project_id IS NOT NULL
          AND target_id ~ '^[0-9a-f-]{36}$';
        INSERT INTO project_membership_events (at, project_id, user_id, event, role, actor_id)
        SELECT at, project_id, actor_id, 'add', 'owner', actor_id FROM audit_events
        WHERE action = 'project.create' AND project_id IS NOT NULL AND actor_id IS NOT NULL;
    """)

    member = "project_id IN (SELECT webcheck_member_projects())"
    sysx = "webcheck_is_system()"
    websites_of_mine = f"(SELECT id FROM websites WHERE {member})"
    policies = {
        "projects": [
            # a creator must see the row they insert (INSERT ... RETURNING) before their membership exists:
            # their own personal project, or a project with no members yet (only exists mid-creation)
            ("read_write", "ALL", f"{sysx} OR id IN (SELECT webcheck_member_projects()) OR "
                                  "personal_owner_id = webcheck_uid() OR "
                                  "(webcheck_uid() IS NOT NULL AND webcheck_project_is_empty(id))",
             f"{sysx} OR id IN (SELECT webcheck_member_projects()) OR personal_owner_id = webcheck_uid() OR "
             "(webcheck_uid() IS NOT NULL AND webcheck_project_is_empty(id))"),
            ("create", "INSERT", None, f"{sysx} OR (webcheck_uid() IS NOT NULL AND "
                                       "(personal_owner_id IS NULL OR personal_owner_id = webcheck_uid()))"),
            ("platform_admin_read", "SELECT", "webcheck_is_platform_admin()", None),
        ],
        "project_members": [
            # own memberships always visible (also lets INSERT ... RETURNING see the row just added)
            ("read", "SELECT", f"{sysx} OR {member} OR user_id = webcheck_uid() OR webcheck_is_platform_admin()",
             None),
            ("add", "INSERT", None, f"{sysx} OR {member} OR "
                                    "(user_id = webcheck_uid() AND webcheck_project_is_empty(project_id))"),
            ("change", "UPDATE", f"{sysx} OR {member}", f"{sysx} OR {member}"),
            # SELECT ... FOR SHARE needs an UPDATE policy: platform administrators may lock (and so read)
            # a membership while deciding on a target, but the WITH CHECK (false) means never change one
            ("platform_admin_lock", "UPDATE", "webcheck_is_platform_admin()", "false"),
            ("remove", "DELETE", f"{sysx} OR {member}", None),
        ],
        "websites": [("member", "ALL", f"{sysx} OR {member}", f"{sysx} OR {member}")],
        "scans": [("visible", "ALL",
                   f"{sysx} OR website_id IN {websites_of_mine} OR (website_id IS NULL AND user_id = webcheck_uid())"
                   " OR (website_id IS NULL AND user_id IS NULL AND owner_session IS NOT NULL AND "
                   "owner_session = current_setting('webcheck.owner_session', true))",
                   f"{sysx} OR website_id IN {websites_of_mine} OR (website_id IS NULL AND user_id = webcheck_uid())"
                   " OR (website_id IS NULL AND user_id IS NULL AND owner_session IS NOT NULL AND "
                   "owner_session = current_setting('webcheck.owner_session', true))")],
        "findings": [("of_visible_scans", "ALL", f"{sysx} OR EXISTS (SELECT 1 FROM scans WHERE scans.id = scan_id)",
                      f"{sysx} OR EXISTS (SELECT 1 FROM scans WHERE scans.id = scan_id)")],
        "notifications": [("own", "ALL", f"{sysx} OR user_id = webcheck_uid()", f"{sysx} OR user_id = webcheck_uid()")],
        "alerted_issues": [("member", "ALL", f"{sysx} OR website_id IN {websites_of_mine}",
                            f"{sysx} OR website_id IN {websites_of_mine}")],
        "internal_targets": [("member_or_platform_admin", "ALL", f"{sysx} OR {member} OR webcheck_is_platform_admin()",
                              f"{sysx} OR {member} OR webcheck_is_platform_admin()")],
        "project_membership_events": [
            ("read", "SELECT", f"{sysx} OR {member} OR user_id = webcheck_uid() OR webcheck_is_platform_admin()", None),
            ("insert", "INSERT", None, "true"),          # written by the definer trigger
        ],
    }
    for table in RLS_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        for name, cmd, using, check in policies[table]:
            sql = f"CREATE POLICY {table}_{name} ON {table} FOR {cmd}"
            if using:
                sql += f" USING ({using})"
            if check:
                sql += f" WITH CHECK ({check})"
            op.execute(sql)


def downgrade_refusal(conn) -> str | None:
    # R-03 rule: refuse if this would drop membership history beyond today's members
    history = conn.scalar(sa.text(
        "SELECT count(*) FROM project_membership_events WHERE event <> 'add' OR actor_id IS NOT NULL"))
    return (f"project_membership_events holds {history} row(s) of membership history that the two-person "
            "approval rule depends on" if history else None)


def downgrade() -> None:
    preflight_downgrade()
    step_refusal(downgrade_refusal)
    for table in RLS_TABLES:
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
        for (pol,) in op.get_bind().execute(sa.text("SELECT policyname FROM pg_policies WHERE tablename = :t"),
                                            {"t": table}).all():
            op.execute(f'DROP POLICY "{pol}" ON {table}')
    op.execute("""
        DROP TRIGGER project_members_history ON project_members;
        DROP FUNCTION project_membership_record();
        DROP TABLE project_membership_events;
        DROP FUNCTION project_membership_events_append_only();
        DROP FUNCTION webcheck_scan_counts(text, uuid);
        DROP FUNCTION webcheck_project_is_empty(uuid);
        DROP FUNCTION webcheck_member_projects();
        DROP FUNCTION webcheck_is_platform_admin();
        DROP FUNCTION webcheck_is_system();
        DROP FUNCTION webcheck_uid();
        DROP TABLE webcheck_system_roles;
    """)
