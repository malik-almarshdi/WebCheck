"""P0 (F-03): append-only audit trail.

The trigger stops ordinary UPDATE, DELETE and TRUNCATE. It protects against
application bugs and mistakes, not against someone holding the database
owner's credentials: for that, run the app as a role that has only INSERT and
SELECT on audit_events (see docs/SECURITY.md, "Audit trail").

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-29
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = '0009'
down_revision = '0008'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('audit_events',
    sa.Column('id', sa.BigInteger(), autoincrement=True, nullable=False),
    sa.Column('at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('actor_id', sa.UUID(), nullable=True),
    sa.Column('actor_email', sa.String(length=254), nullable=True),
    sa.Column('action', sa.String(length=64), nullable=False),
    sa.Column('outcome', sa.String(length=16), server_default='success', nullable=False),
    sa.Column('project_id', sa.UUID(), nullable=True),
    sa.Column('target_type', sa.String(length=32), nullable=True),
    sa.Column('target_id', sa.String(length=100), nullable=True),
    sa.Column('client', sa.String(length=64), nullable=True),
    sa.Column('request_id', sa.String(length=64), nullable=True),
    sa.Column('details', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"),
              nullable=False),
    sa.CheckConstraint("outcome IN ('success', 'denied', 'failure')", name='ck_audit_events_outcome'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_audit_events_at', 'audit_events', [sa.literal_column('at DESC')], unique=False)
    op.create_index('ix_audit_events_project_at', 'audit_events', ['project_id', sa.literal_column('at DESC')],
                    unique=False)
    op.create_index('ix_audit_events_actor_at', 'audit_events', ['actor_id', sa.literal_column('at DESC')],
                    unique=False)
    op.execute("""
        CREATE FUNCTION audit_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            -- purges (retention, test fixtures) may delete; nobody may rewrite an event
            IF TG_OP <> 'UPDATE' AND coalesce(current_setting('webcheck.audit_purge', true), '') = 'on' THEN
                RETURN OLD;                     -- ignored for the statement-level TRUNCATE trigger
            END IF;
            RAISE EXCEPTION 'audit_events is append-only (% refused)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END $$;
    """)
    op.execute("CREATE TRIGGER audit_events_no_update_delete BEFORE UPDATE OR DELETE ON audit_events "
               "FOR EACH ROW EXECUTE FUNCTION audit_events_append_only()")
    op.execute("CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events "
               "FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only()")


def downgrade() -> None:
    # Review R-03: refuse rather than drop the security audit trail.
    count = op.get_bind().scalar(sa.text("SELECT count(*) FROM audit_events"))
    if count:
        raise RuntimeError(f"Refusing to downgrade: audit_events holds {count} row(s) (the security audit trail), which this "
                           "step would delete. Export them and remove them deliberately first.")
    op.execute("DROP TRIGGER audit_events_no_truncate ON audit_events")
    op.execute("DROP TRIGGER audit_events_no_update_delete ON audit_events")
    op.execute("DROP FUNCTION audit_events_append_only()")
    op.drop_index('ix_audit_events_actor_at', table_name='audit_events')
    op.drop_index('ix_audit_events_project_at', table_name='audit_events')
    op.drop_index('ix_audit_events_at', table_name='audit_events')
    op.drop_table('audit_events')
