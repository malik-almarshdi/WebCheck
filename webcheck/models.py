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

from sqlalchemy import (BigInteger, CheckConstraint, DateTime, ForeignKey, Index, Integer, SmallInteger, String,
                        Text, func, text)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

SCAN_STATUSES = ("queued", "running", "completed", "failed", "cancelled")
ACTIVE_SCAN_STATUSES = ("queued", "running")
SEVERITIES = ("critical", "high", "medium", "low", "info")
RESULT_SCHEMA_VERSION = 1


class Base(DeclarativeBase):
    pass


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    # who may see it: an anonymous browser session (v1.1 behaviour)...
    owner_session: Mapped[str | None] = mapped_column(String(64))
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
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    findings: Mapped[list["Finding"]] = relationship(back_populates="scan", cascade="all, delete-orphan",
                                                     passive_deletes=True, order_by="Finding.position")

    __table_args__ = (
        CheckConstraint(_in("status", SCAN_STATUSES), name="ck_scans_status"),
        CheckConstraint(_in("trigger", ("manual", "scheduled")), name="ck_scans_trigger"),
        Index("ix_scans_owner_session_created", "owner_session", text("created_at DESC")),
        Index("ix_scans_active_heartbeat", "heartbeat_at", postgresql_where=text(_in("status", ACTIVE_SCAN_STATUSES))),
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
