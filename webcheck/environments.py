"""Project environments and retention settings (Phase 2).

An environment is a named stage of a project (development, test, staging, production, other). A
website may be assigned to one environment of its own project; the database enforces that with a
composite foreign key, and deleting an environment only clears the websites' assignment.

Authorisation follows webcheck/policy.py: viewers see environments, admins manage them, owners set the
project's retention period. As everywhere, the role is re-checked inside the writing transaction with
the membership row locked (review R-02), every change is audited in the same transaction, and
non-members get "not found".
"""
from __future__ import annotations

import logging
import uuid

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

from webcheck.models import ENVIRONMENT_KINDS, RETENTION_DAYS_RANGE, Environment, Project, Website
from webcheck.policy import require

log = logging.getLogger("webcheck.environments")
MAX_ENVIRONMENTS_PER_PROJECT = 20
MISSING = object()                       # "environment_id" absent from the request (checked after authorisation)


class EnvironmentError_(ValueError):
    """A request that cannot be carried out as given (HTTP 400)."""


def _uuid(value) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError):
        return None


def _clean(name, kind, description) -> tuple[str, str, str]:
    name = " ".join(str(name or "").split())
    if not 1 <= len(name) <= 60:
        raise EnvironmentError_("Give the environment a name of 1 to 60 characters.")
    kind = str(kind or "other").strip().lower()
    if kind not in ENVIRONMENT_KINDS:
        raise EnvironmentError_(f"Kind must be one of: {', '.join(ENVIRONMENT_KINDS)}.")
    description = str(description or "").strip()
    if len(description) > 500:
        raise EnvironmentError_("Keep the description under 500 characters.")
    return name, kind, description


def environment_public(e: Environment, websites: int | None = None) -> dict:
    out = {"id": str(e.id), "project_id": str(e.project_id), "name": e.name, "kind": e.kind,
           "description": e.description, "created_at": e.created_at.isoformat() if e.created_at else None}
    if websites is not None:
        out["websites"] = websites
    return out


class EnvironmentService:
    def __init__(self, db, projects, audit):
        self.db, self.projects, self.audit = db, projects, audit

    def _found(self, user_id, project_id, action):
        found = self.projects.get(user_id, project_id)
        if found is None:
            raise LookupError("project not found")
        require(found[1], action)
        return found[0]

    def list(self, user_id, project_id) -> list[dict]:
        project = self._found(user_id, project_id, "environment.view")
        with self.db.session() as s:
            counts = dict(s.execute(select(Website.environment_id, func.count())
                                    .where(Website.project_id == project.id, Website.environment_id.is_not(None))
                                    .group_by(Website.environment_id)).all())
            rows = s.scalars(select(Environment).where(Environment.project_id == project.id)
                             .order_by(Environment.kind, func.lower(Environment.name))).all()
            return [environment_public(e, counts.get(e.id, 0)) for e in rows]

    def create(self, user_id, project_id, name, kind=None, description=None) -> dict:
        project = self._found(user_id, project_id, "environment.manage")
        name, kind, description = _clean(name, kind, description)
        try:
            with self.db.session() as s:
                self.projects._require_locked(s, project.id, user_id, "environment.manage")
                n = s.scalar(select(func.count()).select_from(Environment).where(Environment.project_id == project.id))
                if n >= MAX_ENVIRONMENTS_PER_PROJECT:
                    raise EnvironmentError_(f"A project can have up to {MAX_ENVIRONMENTS_PER_PROJECT} environments.")
                env = Environment(project_id=project.id, name=name, kind=kind, description=description)
                s.add(env)
                s.flush()
                self.audit.record(s, actor_id=user_id, action="environment.create", project_id=project.id,
                                  target_type="environment", target_id=str(env.id), details={"name": name, "kind": kind})
                out = environment_public(env, 0)
        except IntegrityError:
            raise EnvironmentError_("This project already has an environment with that name.") from None
        return out

    def update(self, user_id, project_id, environment_id, name=None, kind=None, description=None) -> dict:
        project = self._found(user_id, project_id, "environment.manage")
        eid = _uuid(environment_id)
        if eid is None:
            raise LookupError("environment not found")
        try:
            with self.db.session() as s:
                self.projects._require_locked(s, project.id, user_id, "environment.manage")
                env = s.scalar(select(Environment).where(Environment.id == eid, Environment.project_id == project.id)
                               .with_for_update())
                if env is None:
                    raise LookupError("environment not found")
                new = _clean(env.name if name is None else name, env.kind if kind is None else kind,
                             env.description if description is None else description)
                changes = {k: [old, v] for k, old, v in zip(("name", "kind", "description"),
                                                             (env.name, env.kind, env.description), new, strict=True)
                           if old != v}
                env.name, env.kind, env.description = new
                if changes:
                    self.audit.record(s, actor_id=user_id, action="environment.update", project_id=project.id,
                                      target_type="environment", target_id=str(env.id),
                                      details={k: v[1] for k, v in changes.items() if k != "description"}
                                      | ({"description_changed": True} if "description" in changes else {}))
                s.flush()
                out = environment_public(env)
        except IntegrityError:
            raise EnvironmentError_("This project already has an environment with that name.") from None
        return out

    def delete(self, user_id, project_id, environment_id) -> None:
        project = self._found(user_id, project_id, "environment.manage")
        eid = _uuid(environment_id)
        if eid is None:
            raise LookupError("environment not found")
        with self.db.session() as s:
            self.projects._require_locked(s, project.id, user_id, "environment.manage")
            env = s.scalar(select(Environment).where(Environment.id == eid, Environment.project_id == project.id)
                           .with_for_update())
            if env is None:
                raise LookupError("environment not found")
            s.delete(env)                                      # websites keep existing; their assignment clears
            self.audit.record(s, actor_id=user_id, action="environment.delete", project_id=project.id,
                              target_type="environment", target_id=str(eid), details={"name": env.name})

    def assign(self, user_id, project_id, website_id, environment_id) -> dict:
        """Put a website in one of its project's environments (None: no environment)."""
        project = self._found(user_id, project_id, "website.update")
        if environment_id is MISSING:
            raise EnvironmentError_("Send a JSON body with 'environment_id' (or null for none).")
        wid = _uuid(website_id)
        eid = None if environment_id in (None, "") else _uuid(environment_id)
        if wid is None or (environment_id not in (None, "") and eid is None):
            raise LookupError("not found")
        with self.db.session() as s:
            self.projects._require_locked(s, project.id, user_id, "website.update")
            if eid is not None and s.scalar(select(Environment.id).where(
                    Environment.id == eid, Environment.project_id == project.id)) is None:
                raise LookupError("environment not found")
            res = s.execute(update(Website).where(Website.id == wid, Website.project_id == project.id)
                            .values(environment_id=eid))
            if res.rowcount != 1:
                raise LookupError("website not found")
            self.audit.record(s, actor_id=user_id, action="website.environment", project_id=project.id,
                              target_type="website", target_id=str(wid),
                              details={"environment_id": str(eid) if eid else None})
        return {"website_id": str(wid), "environment_id": str(eid) if eid else None}

    # -- retention -----------------------------------------------------------------------------------
    def retention(self, user_id, project_id) -> int:
        return self._found(user_id, project_id, "project.view").retention_days

    def set_retention(self, user_id, project_id, days) -> int:
        project = self._found(user_id, project_id, "project.retention")
        lo, hi = RETENTION_DAYS_RANGE
        if isinstance(days, bool) or not isinstance(days, int) or not lo <= days <= hi:
            raise EnvironmentError_(f"Retention must be a whole number of days from {lo} to {hi}.")
        with self.db.session() as s:
            row = s.get(Project, project.id, with_for_update={"key_share": True})
            self.projects._require_locked(s, row.id, user_id, "project.retention")
            old, row.retention_days = row.retention_days, days
            self.audit.record(s, actor_id=user_id, action="project.retention", project_id=row.id,
                              target_type="project", target_id=str(row.id), details={"from": old, "to": days})
        log.info("retention changed", extra={"event": "project_retention", "project_id": str(project.id)})
        return days
