"""Production readiness: invitations, password recovery, MFA, single sign-on links, monitoring counts.

* ``project_invitations`` (SEC-04): a member is added by invitation, whether or not an account exists for
  the address, so adding a member no longer tells anyone which addresses have accounts. Only the token's
  SHA-256 is stored; whoever holds the token and signs in (or creates the account) with that address
  accepts it. Row-level security: members of the project; acceptance and lookup by token go through two
  definer functions, because the invitee is not a member yet.
* ``password_resets``: single-use, one-hour links; only the token's SHA-256 is stored.
* ``users.mfa_*`` and ``mfa_recovery_codes``: TOTP (RFC 6238) second factor. The shared secret is stored
  encrypted (AES-256-GCM, key derived from the secret key); recovery codes are stored as SHA-256 hashes.
* ``oidc_identities``: the (issuer, subject) pair a single sign-on account is linked to.
* ``webcheck_scan_metrics()``: queue and outcome counts for /metrics. The web role cannot count other
  projects' scans (row-level security), so this definer function returns counts only, never rows.

Revision ID: 0024
Revises: 0023
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from webcheck.migration_preflight import preflight_downgrade, step_refusal

revision = '0024'
down_revision = '0023'
branch_labels = None
depends_on = None

ROLES = ("owner", "admin", "tester", "viewer")


def upgrade() -> None:
    roles = ", ".join(f"'{r}'" for r in ROLES)
    op.create_table('project_invitations',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('project_id', sa.UUID(), nullable=False),
        sa.Column('email', sa.String(length=254), nullable=False),
        sa.Column('role', sa.String(length=16), nullable=False),
        sa.Column('token_hash', sa.String(length=64), nullable=False),
        sa.Column('invited_by', sa.UUID(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('accepted_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('accepted_by', sa.UUID(), nullable=True),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('emailed', sa.Boolean(), server_default=sa.text('false'), nullable=False),
        sa.CheckConstraint(f"role IN ({roles})", name='ck_project_invitations_role'),
        sa.CheckConstraint("token_hash ~ '^[0-9a-f]{64}$'", name='ck_project_invitations_token'),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['invited_by'], ['users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['accepted_by'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('token_hash', name='uq_project_invitations_token'),
    )
    # one open invitation per address and project
    op.execute("CREATE UNIQUE INDEX uq_project_invitations_open ON project_invitations (project_id, lower(email)) "
               "WHERE accepted_at IS NULL AND revoked_at IS NULL")
    member = "webcheck_is_system() OR project_id IN (SELECT webcheck_member_projects())"
    op.execute("ALTER TABLE project_invitations ENABLE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY project_invitations_member ON project_invitations FOR ALL "
               f"USING ({member}) WITH CHECK ({member})")

    op.create_table('password_resets',
        sa.Column('id', sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column('user_id', sa.UUID(), nullable=False),
        sa.Column('token_hash', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('issued_by', sa.UUID(), nullable=True),          # an administrator, or NULL for self-service
        sa.CheckConstraint("token_hash ~ '^[0-9a-f]{64}$'", name='ck_password_resets_token'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['issued_by'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('token_hash', name='uq_password_resets_token'),
    )

    op.add_column('users', sa.Column('mfa_secret', sa.LargeBinary(), nullable=True))
    op.add_column('users', sa.Column('mfa_enabled_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('users', sa.Column('mfa_last_step', sa.BigInteger(), nullable=True))
    op.add_column('users', sa.Column('password_changed_at', sa.DateTime(timezone=True), nullable=True))
    # FR-02: set only when the address was proven (a token e-mailed to it was used, or the identity provider
    # verified it); single sign-on links by address only to such accounts
    op.add_column('users', sa.Column('email_verified_at', sa.DateTime(timezone=True), nullable=True))
    op.create_table('mfa_recovery_codes',
        sa.Column('id', sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column('user_id', sa.UUID(), nullable=False),
        sa.Column('code_hash', sa.String(length=64), nullable=False),
        sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("code_hash ~ '^[0-9a-f]{64}$'", name='ck_mfa_recovery_codes_hash'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('user_id', 'code_hash', name='uq_mfa_recovery_codes'),
    )

    op.create_table('oidc_identities',
        sa.Column('user_id', sa.UUID(), nullable=False),
        sa.Column('issuer', sa.String(length=500), nullable=False),
        sa.Column('subject', sa.String(length=255), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('last_login_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('issuer', 'subject'),
    )

    op.execute("""
        -- lookup by token for the acceptance page: the invitee is not a member, so RLS hides the row
        CREATE FUNCTION webcheck_invitation_lookup(token_hash_in text)
        RETURNS TABLE (invitation_id uuid, project_id uuid, project_name text, email text, role text,
                       state text, emailed boolean)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
            SELECT i.id, i.project_id, p.name::text, i.email::text, i.role::text,
                   CASE WHEN i.revoked_at IS NOT NULL THEN 'revoked'
                        WHEN i.accepted_at IS NOT NULL THEN 'accepted'
                        WHEN i.expires_at <= now() THEN 'expired' ELSE 'open' END,
                   i.emailed
            FROM project_invitations i JOIN projects p ON p.id = i.project_id
            WHERE i.token_hash = token_hash_in
        $$;
        -- acceptance: only the signed-in user whose address the invitation names, while it is open
        CREATE FUNCTION webcheck_accept_invitation(token_hash_in text) RETURNS uuid
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
        DECLARE inv project_invitations%ROWTYPE; me uuid := webcheck_uid(); my_email text;
        BEGIN
            IF me IS NULL THEN RAISE EXCEPTION 'not signed in' USING ERRCODE = 'insufficient_privilege'; END IF;
            SELECT email INTO my_email FROM users WHERE id = me AND is_active;
            SELECT * INTO inv FROM project_invitations WHERE token_hash = token_hash_in FOR UPDATE;
            IF NOT FOUND OR inv.revoked_at IS NOT NULL OR inv.accepted_at IS NOT NULL OR inv.expires_at <= now()
               OR my_email IS NULL OR lower(inv.email) <> lower(my_email) THEN
                RETURN NULL;
            END IF;
            -- FR-12: the inviter must still be allowed to add members (an owner of the project) when it is used
            IF NOT EXISTS (SELECT 1 FROM project_members m WHERE m.project_id = inv.project_id
                           AND m.user_id = inv.invited_by AND m.role = 'owner') THEN
                RETURN NULL;
            END IF;
            INSERT INTO project_members (project_id, user_id, role) VALUES (inv.project_id, me, inv.role)
                ON CONFLICT (project_id, user_id) DO NOTHING;
            UPDATE project_invitations SET accepted_at = now(), accepted_by = me WHERE id = inv.id;
            RETURN inv.project_id;
        END $$;
        -- counts only, for monitoring: queued and running scans, and outcomes in the last hour
        CREATE FUNCTION webcheck_scan_metrics() RETURNS TABLE (metric text, status text, n bigint)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
            SELECT 'active', status::text, count(*) FROM scans WHERE status IN ('queued', 'running') GROUP BY status
            UNION ALL
            SELECT 'finished_last_hour', status::text, count(*) FROM scans
            WHERE finished_at > now() - interval '1 hour' GROUP BY status
        $$;
        -- FR-10: only the web app's role may call them (granted by grant-app-role); not PUBLIC, not workers
        REVOKE ALL ON FUNCTION webcheck_invitation_lookup(text) FROM PUBLIC;
        REVOKE ALL ON FUNCTION webcheck_accept_invitation(text) FROM PUBLIC;
        REVOKE ALL ON FUNCTION webcheck_scan_metrics() FROM PUBLIC;
    """)


def downgrade_refusal(conn) -> str | None:
    n = conn.scalar(sa.text("SELECT count(*) FROM users WHERE mfa_enabled_at IS NOT NULL"))
    m = conn.scalar(sa.text("SELECT count(*) FROM oidc_identities"))
    parts = [f"{n} account(s) with a second factor" if n else "", f"{m} single sign-on link(s)" if m else ""]
    parts = [p for p in parts if p]
    return ("would remove " + " and ".join(parts)) if parts else None


def downgrade() -> None:
    preflight_downgrade()
    step_refusal(downgrade_refusal)
    op.execute("DROP FUNCTION IF EXISTS webcheck_scan_metrics()")
    op.execute("DROP FUNCTION IF EXISTS webcheck_accept_invitation(text)")
    op.execute("DROP FUNCTION IF EXISTS webcheck_invitation_lookup(text)")
    op.drop_table('oidc_identities')
    op.drop_table('mfa_recovery_codes')
    op.drop_column('users', 'email_verified_at')
    op.drop_column('users', 'password_changed_at')
    op.drop_column('users', 'mfa_last_step')
    op.drop_column('users', 'mfa_enabled_at')
    op.drop_column('users', 'mfa_secret')
    op.drop_table('password_resets')
    op.execute("DROP INDEX IF EXISTS uq_project_invitations_open")
    op.drop_table('project_invitations')
