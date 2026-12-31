"""SQLAlchemy models. The schema is created and changed only by Alembic migrations.

Design notes (see the Phase 1 audit, "Database schema and ERD"):

* ``scans.result`` keeps the engine's result dict unchanged (JSONB), tagged with
  ``result_schema_version``, so the PDF, the JSON API and the existing UI work
  for stored scans exactly as for live ones.
* ``findings`` copies each finding into a row, so issues can be queried,
  compared between scans and tracked. ``fingerprint`` identifies "the same
  problem" across scans; it never includes line numbers, which shift on edits.
* Scan ids stay 32-character hex strings (uuid4().hex), the format of the
  existing API.
"""
from __future__ import annotations

from datetime import datetime

import uuid

from sqlalchemy import (BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, Index,
                        Integer, LargeBinary, MetaData, SmallInteger, String, Text, UniqueConstraint, func, text)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

SCAN_STATUSES = ("queued", "running", "completed", "failed", "cancelled")
ACTIVE_SCAN_STATUSES = ("queued", "running")
SEVERITIES = ("critical", "high", "medium", "low", "info")
MONITORING_FREQUENCIES = ("daily", "weekly")
ENVIRONMENT_KINDS = ("development", "test", "staging", "production", "other")
EVIDENCE_KINDS = ("screenshot", "html", "console", "network", "har", "json", "text")
MAX_EVIDENCE_BYTES = 10 * 1024 * 1024              # per item (migration 0020)
RETENTION_DAYS_RANGE = (7, 3650)
CREDENTIAL_KINDS = ("form_login", "http_basic", "bearer_token", "header", "cookie")
RESULT_SCHEMA_VERSION = 1


class Base(DeclarativeBase):
    # explicit constraint names, so every migration can also be reversed
    metadata = MetaData(naming_convention={
        "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
        "uq": "uq_%(table_name)s_%(column_0_name)s",
    })


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class User(Base):
    """A person who signs in. E-mail addresses are unique regardless of letter case."""
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True,
                                          server_default=text("gen_random_uuid()"))
    email: Mapped[str] = mapped_column(String(254))
    password_hash: Mapped[str] = mapped_column(Text)
    is_active: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))
    # bumped to sign out every session of this user (cookies carry the value they were issued with)
    session_version: Mapped[int] = mapped_column(Integer, server_default=text("1"))
    failed_logins: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # P0 (F-01): may approve internal targets and manage accounts; granted only from the command line
    is_platform_admin: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    # production readiness (0024): TOTP second factor (secret encrypted), last accepted time step (no replay)
    mfa_secret: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)
    mfa_enabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    mfa_last_step: Mapped[int | None] = mapped_column(BigInteger)
    password_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        Index("uq_users_email_lower", func.lower(text("email")), unique=True),
    )


PROJECT_ROLES = ("viewer", "tester", "admin", "owner")     # increasing rights; see webcheck/policy.py


class Project(Base):
    """A team's workspace: websites, scans and (later) test targets belong to a project.

    Every user gets one personal project (``personal_owner_id``) so that single-user use works as in M1.
    """
    __tablename__ = "projects"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True,
                                          server_default=text("gen_random_uuid()"))
    name: Mapped[str] = mapped_column(String(100))
    personal_owner_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # who created it (set by the database from the request context; migration 0018, review P1-R06)
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), server_default=text("webcheck_uid()"))
    # Phase 2: scans older than this (with findings and evidence) are deleted (webcheck/retention.py)
    retention_days: Mapped[int] = mapped_column(Integer, server_default="365")

    __table_args__ = (
        Index("uq_projects_personal_owner", "personal_owner_id", unique=True,
              postgresql_where=text("personal_owner_id IS NOT NULL")),
        CheckConstraint("retention_days BETWEEN 7 AND 3650", name="ck_projects_retention_days"),
    )


class Environment(Base):
    """A project's named environment (Phase 2). Websites may belong to one of their own project's."""
    __tablename__ = "environments"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True,
                                          server_default=text("gen_random_uuid()"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(60))
    kind: Mapped[str] = mapped_column(String(16), server_default="other")
    description: Mapped[str] = mapped_column(Text, server_default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        CheckConstraint(_in("kind", ENVIRONMENT_KINDS), name="ck_environments_kind"),
        CheckConstraint("length(btrim(name)) BETWEEN 1 AND 60", name="ck_environments_name"),
        UniqueConstraint("project_id", "name", name="uq_environments_project_name"),
        UniqueConstraint("project_id", "id", name="uq_environments_project_id"),
    )


class ProjectMember(Base):
    __tablename__ = "project_members"

    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    role: Mapped[str] = mapped_column(String(16))
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        CheckConstraint(_in("role", PROJECT_ROLES), name="ck_project_members_role"),
        Index("ix_project_members_user", "user_id"),
    )


class Website(Base):
    """A site a project manages. ``normalized_url`` makes "Example.com/" and "example.com" the same site.

    ``user_id`` is who added it (kept when they leave: SET NULL); access goes by ``project_id``.
    """
    __tablename__ = "websites"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True,
                                          server_default=text("gen_random_uuid()"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    name: Mapped[str] = mapped_column(String(100))
    url: Mapped[str] = mapped_column(Text)
    normalized_url: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # M1.5 monitoring: when enabled, the scheduler scans it once next_scan_at has passed
    monitoring_enabled: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    monitoring_frequency: Mapped[str] = mapped_column(String(8), server_default="daily")
    next_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_scheduled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Phase 2: an environment of the same project (composite FK; deleting it clears only this column)
    environment_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    # Phase 5: browser / credential / API / restricted-path settings (webcheck/test_profiles.py)
    test_profile: Mapped[dict] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))

    __table_args__ = (
        CheckConstraint(_in("monitoring_frequency", MONITORING_FREQUENCIES), name="ck_websites_frequency"),
        CheckConstraint("jsonb_typeof(test_profile) = 'object' AND pg_column_size(test_profile) <= 16384",
                        name="ck_websites_test_profile"),
        Index("ix_websites_due", "next_scan_at", postgresql_where=text("monitoring_enabled")),
        Index("uq_websites_project_url", "project_id", "normalized_url", unique=True),
        Index("ix_websites_project_name", "project_id", "name"),
        Index("ix_websites_environment", "environment_id"),
        ForeignKeyConstraint(["project_id", "environment_id"], ["environments.project_id", "environments.id"],
                             name="fk_websites_environment", ondelete="SET NULL (environment_id)"),
    )


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    # who may see it: a signed-in user, or (user_id NULL) an anonymous browser session as in v1.1
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    owner_session: Mapped[str | None] = mapped_column(String(64))
    website_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("websites.id", ondelete="CASCADE"))
    trigger: Mapped[str] = mapped_column(String(16), server_default="manual")
    url: Mapped[str] = mapped_column(Text)
    final_url: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16))
    options: Mapped[dict] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    progress: Mapped[dict] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    error: Mapped[str | None] = mapped_column(Text)
    availability_state: Mapped[str | None] = mapped_column(String(32))
    pages_scanned: Mapped[int | None] = mapped_column(Integer)
    total_issues: Mapped[int | None] = mapped_column(Integer)
    severity_counts: Mapped[dict | None] = mapped_column(JSONB)
    result: Mapped[dict | None] = mapped_column(JSONB)
    result_schema_version: Mapped[int | None] = mapped_column(SmallInteger)
    # M1.6 health score (webcheck/scoring.py); NULL for unfinished or cancelled scans
    health_score: Mapped[int | None] = mapped_column(SmallInteger)
    score_version: Mapped[int | None] = mapped_column(SmallInteger)
    score_breakdown: Mapped[dict | None] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # P0 (F-19, F-09): the process holding the scan. Heartbeats, start and save only touch the row while
    # it still names this process, so a scan recovered by another process is never resumed or overwritten.
    lease_owner: Mapped[str | None] = mapped_column(String(64))
    # set by a cancel request handled in any process; the holding process sees it on its next heartbeat
    cancel_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # P1 durable queue (webcheck/queue.py): one active scan per owner_key across every process;
    # workers claim by (priority, created_at) once available_at has passed; attempts counts claims.
    owner_key: Mapped[str | None] = mapped_column(String(100))
    priority: Mapped[int] = mapped_column(SmallInteger, server_default=text("0"))
    attempts: Mapped[int] = mapped_column(SmallInteger, server_default=text("0"))
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    findings: Mapped[list["Finding"]] = relationship(back_populates="scan", cascade="all, delete-orphan",
                                                     passive_deletes=True, order_by="Finding.position")

    __table_args__ = (
        CheckConstraint(_in("status", SCAN_STATUSES), name="ck_scans_status"),
        CheckConstraint(_in("trigger", ("manual", "scheduled")), name="ck_scans_trigger"),
        CheckConstraint("health_score IS NULL OR health_score BETWEEN 0 AND 100", name="ck_scans_health_score"),
        Index("ix_scans_owner_session_created", "owner_session", text("created_at DESC")),
        Index("ix_scans_user_created", "user_id", text("created_at DESC")),
        Index("ix_scans_website_created", "website_id", text("created_at DESC")),
        Index("ix_scans_finished_at", "finished_at"),                 # retention (Phase 2)
        # never two overlapping scans of one website, even across processes
        Index("uq_scans_website_active", "website_id", unique=True,
              postgresql_where=text(_in("status", ACTIVE_SCAN_STATUSES))),
        Index("ix_scans_active_heartbeat", "heartbeat_at", postgresql_where=text(_in("status", ACTIVE_SCAN_STATUSES))),
        Index("uq_scans_owner_active", "owner_key", unique=True,
              postgresql_where=text(_in("status", ACTIVE_SCAN_STATUSES) + " AND owner_key IS NOT NULL")),
        Index("ix_scans_claim", "priority", "created_at", postgresql_where=text("status = 'queued'")),
    )


NOTIFICATION_KINDS = ("new_issues", "site_down", "site_recovered")


class Notification(Base):
    """An in-app alert for one user. ``dedupe_key`` is unique per user, so a re-saved scan never alerts twice."""
    __tablename__ = "notifications"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    website_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("websites.id", ondelete="CASCADE"))
    scan_id: Mapped[str | None] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(Text)
    body: Mapped[str] = mapped_column(Text)
    details: Mapped[dict] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    dedupe_key: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        CheckConstraint(_in("kind", NOTIFICATION_KINDS), name="ck_notifications_kind"),
        CheckConstraint(_in("severity", SEVERITIES), name="ck_notifications_severity"),
        Index("uq_notifications_user_dedupe", "user_id", "dedupe_key", unique=True),
        Index("ix_notifications_user_unread", "user_id", text("created_at DESC"),
              postgresql_where=text("read_at IS NULL")),
        Index("ix_notifications_user_created", "user_id", text("created_at DESC")),
    )


class AlertedIssue(Base):
    """When a website's issue (by fingerprint) was last alerted: an issue is not re-alerted within a week."""
    __tablename__ = "alerted_issues"

    website_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("websites.id", ondelete="CASCADE"), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_alerted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class RateLimit(Base):
    """Shared rate-limit counters (webcheck/ratelimit.py). ``bucket`` holds an HMAC, never a raw IP or e-mail."""
    __tablename__ = "rate_limits"

    bucket: Mapped[str] = mapped_column(String(120), primary_key=True)
    window_start: Mapped[int] = mapped_column(BigInteger, primary_key=True)   # epoch seconds
    hits: Mapped[int] = mapped_column(Integer)

    __table_args__ = (Index("ix_rate_limits_window", "window_start"),)


class Credential(Base):
    """A credential sealed to the vault's public key (Phase 4, webcheck/vault.py). Nothing secret in the clear."""
    __tablename__ = "credentials"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True,
                                          server_default=text("gen_random_uuid()"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(100))
    kind: Mapped[str] = mapped_column(String(16))
    fields: Mapped[list] = mapped_column(JSONB, server_default="[]")
    key_id: Mapped[str] = mapped_column(String(32))
    version: Mapped[int] = mapped_column(Integer, server_default="1")
    ephemeral_public: Mapped[bytes] = mapped_column(LargeBinary)
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        CheckConstraint(_in("kind", CREDENTIAL_KINDS), name="ck_credentials_kind"),
        CheckConstraint("length(btrim(name)) BETWEEN 1 AND 100", name="ck_credentials_name"),
        CheckConstraint("octet_length(ephemeral_public) = 32 AND octet_length(nonce) = 12 "
                        "AND octet_length(ciphertext) BETWEEN 17 AND 20000", name="ck_credentials_sealed"),
        UniqueConstraint("project_id", "name", name="uq_credentials_project_name"),
    )


class Evidence(Base):
    """An artefact a scan produced (Phase 2): screenshot, HTML, console or network log, JSON or text.

    Stored in PostgreSQL so row-level security (through its scan), backups and the restore drill cover
    it. Written by the scan workers only; the web role may read it. Redaction happens before storing
    (webcheck/evidence.py)."""
    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(200))
    content_type: Mapped[str] = mapped_column(String(100))
    sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(Integer)
    data: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        CheckConstraint(_in("kind", EVIDENCE_KINDS), name="ck_evidence_kind"),
        CheckConstraint(f"size_bytes BETWEEN 0 AND {MAX_EVIDENCE_BYTES} AND size_bytes = octet_length(data)",
                        name="ck_evidence_size"),
        CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="ck_evidence_sha256"),
        Index("ix_evidence_scan", "scan_id"),
    )


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    position: Mapped[int] = mapped_column(Integer)          # order in the scan result
    fingerprint: Mapped[str] = mapped_column(String(64))
    check_id: Mapped[str] = mapped_column(String(64))
    issue_type: Mapped[str] = mapped_column(Text)
    category: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16))
    url: Mapped[str] = mapped_column(Text)
    source_page: Mapped[str | None] = mapped_column(Text)
    description: Mapped[str] = mapped_column(Text)
    solution: Mapped[str] = mapped_column(Text)
    impact: Mapped[str | None] = mapped_column(Text)
    evidence: Mapped[str | None] = mapped_column(Text)
    locations: Mapped[list] = mapped_column(JSONB, server_default=text("'[]'::jsonb"))

    scan: Mapped[Scan] = relationship(back_populates="findings")

    __table_args__ = (
        CheckConstraint(_in("severity", SEVERITIES), name="ck_findings_severity"),
        Index("ix_findings_scan", "scan_id", "position"),
        Index("ix_findings_fingerprint", "fingerprint"),
    )


AUDIT_OUTCOMES = ("success", "denied", "failure")


class AuditEvent(Base):
    """Append-only security audit trail (P0, finding F-03; webcheck/audit.py).

    No foreign keys on purpose: an event must outlive the user, project or website it is about.
    A trigger (migration 0009) always refuses UPDATE, and refuses DELETE and TRUNCATE unless the
    session sets ``webcheck.audit_purge = 'on'`` (retention purges and the test fixtures only).
    """
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    actor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    actor_email: Mapped[str | None] = mapped_column(String(254))
    action: Mapped[str] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(16), server_default="success")
    project_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    target_type: Mapped[str | None] = mapped_column(String(32))
    target_id: Mapped[str | None] = mapped_column(String(100))
    client: Mapped[str | None] = mapped_column(String(64))
    request_id: Mapped[str | None] = mapped_column(String(64))
    details: Mapped[dict] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    # Set by the database (migration 0016, review N-04), never by the application:
    db_role: Mapped[str | None] = mapped_column(String(63))
    context_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))

    __table_args__ = (
        CheckConstraint(_in("outcome", AUDIT_OUTCOMES), name="ck_audit_events_outcome"),
        Index("ix_audit_events_at", text("at DESC")),
        Index("ix_audit_events_project_at", "project_id", text("at DESC")),
        Index("ix_audit_events_actor_at", "actor_id", text("at DESC")),
    )


TARGET_STATUSES = ("pending", "approved", "rejected", "revoked")


class InternalTarget(Base):
    """An internal (non-public) host a project may test, once a platform administrator approves it.

    P0, finding F-05; enforced by webcheck/egress.py. Nothing is approved by default. An approval
    names the exact host name, the networks its addresses must fall in, the ports, and an expiry.
    """
    __tablename__ = "internal_targets"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True,
                                          server_default=text("gen_random_uuid()"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    hostname: Mapped[str] = mapped_column(String(253))
    networks: Mapped[list] = mapped_column(JSONB)            # CIDR strings, e.g. ["10.20.30.0/24"]
    ports: Mapped[list] = mapped_column(JSONB)               # e.g. [443]
    reason: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), server_default="pending")
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    requested_days: Mapped[int] = mapped_column(SmallInteger)

    __table_args__ = (
        CheckConstraint(_in("status", TARGET_STATUSES), name="ck_internal_targets_status"),
        CheckConstraint("status <> 'approved' OR (expires_at IS NOT NULL AND decided_by IS NOT NULL)",
                        name="ck_internal_targets_approval"),
        Index("ix_internal_targets_project_host", "project_id", "hostname"),
        Index("ix_internal_targets_status", "status"),
    )


BROWSER_AUTH_THIRD_PARTY = ("block", "public")


class BrowserAuthorization(Base):
    """The target owner's authorisation to test one website with the isolated browser (production readiness:
    the owner's conditions for real-site browser testing, enforced in code; migration 0025).

    A project owner records who authorised testing (``owner_name`` and ``owner_contact``, outside WebCheck) and
    where the written authorisation is kept (``evidence_ref``); a platform administrator who never belonged
    to the project approves it for a limited time (two-person rule, as for internal targets). The worker checks
    it when each browser run starts: approved, not expired, not revoked, and ``origin`` equal to the website's
    current origin. The browser may connect only to ``scope`` (exact host names or ``*.example.com``);
    ``third_party`` says whether other public hosts may load (CDNs, fonts). Intrusive browser probes run only
    when ``intrusive_allowed`` is also set (separately authorised); otherwise the run is observation only.
    """
    __tablename__ = "browser_authorizations"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True,
                                          server_default=text("gen_random_uuid()"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    website_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("websites.id", ondelete="CASCADE"))
    origin: Mapped[str] = mapped_column(String(300))
    scope: Mapped[list] = mapped_column(JSONB)               # ["shop.example.com", "*.cdn.example.com"]
    third_party: Mapped[str] = mapped_column(String(8), server_default="block")
    intrusive_allowed: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    owner_name: Mapped[str] = mapped_column(String(200))
    owner_contact: Mapped[str] = mapped_column(String(254))
    evidence_ref: Mapped[str] = mapped_column(String(500))
    reason: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), server_default="pending")
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    requested_days: Mapped[int] = mapped_column(SmallInteger)

    __table_args__ = (
        CheckConstraint(_in("status", TARGET_STATUSES), name="ck_browser_authorizations_status"),
        CheckConstraint(_in("third_party", BROWSER_AUTH_THIRD_PARTY), name="ck_browser_authorizations_third_party"),
        CheckConstraint("status <> 'approved' OR (expires_at IS NOT NULL AND decided_by IS NOT NULL)",
                        name="ck_browser_authorizations_approval"),
        CheckConstraint("requested_days BETWEEN 1 AND 90", name="ck_browser_authorizations_days"),
        CheckConstraint("jsonb_typeof(scope) = 'array' AND jsonb_array_length(scope) BETWEEN 1 AND 10",
                        name="ck_browser_authorizations_scope"),
        Index("ix_browser_authorizations_website", "website_id", "status"),
    )


class UserSession(Base):
    """A signed-in browser session, kept on the server (P0, finding F-06; webcheck/sessions.py).

    The cookie holds a random token; only its SHA-256 is stored, so a database leak does not
    hand out live sessions. Sign-out, "sign out everywhere", deactivation and expiry end a
    session here, so a copied cookie stops working at once.
    """
    __tablename__ = "user_sessions"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True,
                                          server_default=text("gen_random_uuid()"))
    token_hash: Mapped[str] = mapped_column(String(64))
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_reason: Mapped[str | None] = mapped_column(String(32))
    client: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(200))

    __table_args__ = (
        Index("uq_user_sessions_token_hash", "token_hash", unique=True),
        Index("ix_user_sessions_user_active", "user_id", postgresql_where=text("revoked_at IS NULL")),
        Index("ix_user_sessions_expires", "expires_at"),
    )


class ScanWorker(Base):
    """A running scan-worker pool (P1): for health checks and operations, not for correctness."""
    __tablename__ = "scan_workers"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)          # host:pid:random (= lease owner)
    threads: Mapped[int] = mapped_column(SmallInteger)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (Index("ix_scan_workers_seen", "last_seen_at"),)


class SystemRole(Base):
    """Database roles that row-level security treats as system (the scan workers). P1, F-11."""
    __tablename__ = "webcheck_system_roles"

    rolname: Mapped[str] = mapped_column(String(63), primary_key=True)


MEMBERSHIP_EVENTS = ("add", "role_change", "remove")


class ProjectMembershipEvent(Base):
    """Every membership change, written by a database trigger on project_members (P1, N-10).

    Append-only (UPDATE always refused; DELETE/TRUNCATE only by the owner role) and never part of
    audit retention: the "never a member" rule for target approvals reads it (webcheck/egress.py).
    """
    __tablename__ = "project_membership_events"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True))
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True))
    event: Mapped[str] = mapped_column(String(16))
    role: Mapped[str | None] = mapped_column(String(16))
    actor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))

    __table_args__ = (
        CheckConstraint(_in("event", MEMBERSHIP_EVENTS), name="ck_project_membership_events_event"),
        Index("ix_project_membership_events_project_user", "project_id", "user_id"),
    )


REVIEW_STATUSES = ("open", "confirmed", "false_positive", "accepted_risk", "fixed")


class FindingReview(Base):
    """Phase 9: a person's decision about one finding (by fingerprint) on one website."""
    __tablename__ = "finding_reviews"

    website_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("websites.id", ondelete="CASCADE"), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(16))
    note: Mapped[str] = mapped_column(Text, server_default="")
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        CheckConstraint(_in("status", REVIEW_STATUSES), name="ck_finding_reviews_status"),
        CheckConstraint("length(note) <= 1000", name="ck_finding_reviews_note"),
        CheckConstraint("fingerprint ~ '^[0-9a-f]{16,64}$'", name="ck_finding_reviews_fingerprint"),
    )




class ProjectInvitation(Base):
    """An invitation to a project (SEC-04, migration 0024). Only the token's SHA-256 is stored."""
    __tablename__ = "project_invitations"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True,
                                          server_default=text("gen_random_uuid()"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    email: Mapped[str] = mapped_column(String(254))
    role: Mapped[str] = mapped_column(String(16))
    token_hash: Mapped[str] = mapped_column(String(64))
    invited_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    accepted_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    emailed: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))

    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_project_invitations_token"),
        Index("uq_project_invitations_open", "project_id", func.lower(text("email")), unique=True,
              postgresql_where=text("accepted_at IS NULL AND revoked_at IS NULL")),
    )


class PasswordReset(Base):
    """A single-use password reset link (migration 0024). Only the token's SHA-256 is stored."""
    __tablename__ = "password_resets"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    token_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    issued_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    __table_args__ = (UniqueConstraint("token_hash", name="uq_password_resets_token"),)


class MfaRecoveryCode(Base):
    __tablename__ = "mfa_recovery_codes"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    code_hash: Mapped[str] = mapped_column(String(64))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (UniqueConstraint("user_id", "code_hash", name="uq_mfa_recovery_codes"),)


class OidcIdentity(Base):
    """The single sign-on identity (issuer, subject) an account is linked to (migration 0024)."""
    __tablename__ = "oidc_identities"

    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    issuer: Mapped[str] = mapped_column(String(500), primary_key=True)
    subject: Mapped[str] = mapped_column(String(255), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# Configure every mapper now, at import, before any thread starts. SQLAlchemy configures mappers lazily,
# on first use, under a module-wide lock: if a background thread (maintenance, embedded workers) was
# configuring them when the process forked (gunicorn --preload), the child inherited that lock held and
# hung on its first query (found while verifying issue #5; tests/test_review_m1.py).
# Keep this the last statement of the module: a model defined below it would be configured lazily again.
from sqlalchemy.orm import configure_mappers  # noqa: E402

configure_mappers()
