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

from sqlalchemy import (BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, Index, Integer, MetaData,
                        SmallInteger, String, Text, func, text)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

SCAN_STATUSES = ("queued", "running", "completed", "failed", "cancelled")
ACTIVE_SCAN_STATUSES = ("queued", "running")
SEVERITIES = ("critical", "high", "medium", "low", "info")
MONITORING_FREQUENCIES = ("daily", "weekly")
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

    __table_args__ = (
        Index("uq_users_email_lower", func.lower(text("email")), unique=True),
    )


class Website(Base):
    """A site a user manages. ``normalized_url`` makes "Example.com/" and "example.com" the same site."""
    __tablename__ = "websites"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True,
                                          server_default=text("gen_random_uuid()"))
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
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

    __table_args__ = (
        CheckConstraint(_in("monitoring_frequency", MONITORING_FREQUENCIES), name="ck_websites_frequency"),
        Index("ix_websites_due", "next_scan_at", postgresql_where=text("monitoring_enabled")),
        Index("uq_websites_user_url", "user_id", "normalized_url", unique=True),
        Index("ix_websites_user_name", "user_id", "name"),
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

    findings: Mapped[list["Finding"]] = relationship(back_populates="scan", cascade="all, delete-orphan",
                                                     passive_deletes=True, order_by="Finding.position")

    __table_args__ = (
        CheckConstraint(_in("status", SCAN_STATUSES), name="ck_scans_status"),
        CheckConstraint(_in("trigger", ("manual", "scheduled")), name="ck_scans_trigger"),
        CheckConstraint("health_score IS NULL OR health_score BETWEEN 0 AND 100", name="ck_scans_health_score"),
        Index("ix_scans_owner_session_created", "owner_session", text("created_at DESC")),
        Index("ix_scans_user_created", "user_id", text("created_at DESC")),
        Index("ix_scans_website_created", "website_id", text("created_at DESC")),
        # never two overlapping scans of one website, even across processes
        Index("uq_scans_website_active", "website_id", unique=True,
              postgresql_where=text(_in("status", ACTIVE_SCAN_STATUSES))),
        Index("ix_scans_active_heartbeat", "heartbeat_at", postgresql_where=text(_in("status", ACTIVE_SCAN_STATUSES))),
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
